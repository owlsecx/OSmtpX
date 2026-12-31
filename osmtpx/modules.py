from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, Optional

from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .discovery import discover, infer_root, make_target, run_audit, sniff_kind
from .exporters import report_to_txt
from .findings import MTAS, SEVERITIES, norm_sev
from .identity import __author__, __version__, __website__
from .render import render_compact, render_report
from .rules import RULES
from .rules_view import explain_rule, render_rules
from .save_helpers import offer_clipboard, offer_export, offer_save
from .scoring import compute_score
from .templates import hardened_template, run_demo
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST_REPORT: Dict[str, Any] = {}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST_REPORT.clear()
    _LAST_REPORT.update(rep)

def _ask_path(prompt: str, default: str = "", want_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt, default).strip().strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if want_dir and not path_is_dir(p):
        err("Not a directory: " + str(p)); return None
    if not want_dir and not path_is_file(p):
        err("Not a file: " + str(p)); return None
    return p

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _finish(rep: Dict[str, Any]) -> None:
    rep = _without_accepted(rep)
    _remember(rep)
    min_sev = norm_sev(CONFIG.get("min_severity"), "info")
    render_report(rep, min_sev)
    offer_export(rep, min_sev)
    if rep["findings"]:
        offer_clipboard(report_to_txt(rep, min_sev))

def module_full_audit() -> None:
    print_header("Full Audit — scan a filesystem root")
    hint("Use '/' for this host or the path of a mounted image / extracted backup / container rootfs.")
    root = _ask_path("Root directory", CONFIG.get("default_root", "/"), want_dir=True)
    if not root:
        return
    targets = discover(root)
    if not targets:
        warn("No MTA configuration files found under " + str(root))
        return
    for t in targets:
        info("found " + t.kind.ljust(15) + " " + t.display)
    print(progress_bar(1, 1, label="parsing & evaluating " + str(len(targets)) + " files"))
    _finish(run_audit(targets, root))

def _single_file(kind_hint: str, title: str, default: str) -> None:
    print_header(title)
    p = _ask_path("Configuration file", default)
    if not p:
        return
    try:
        t = make_target(kind_hint, p)
    except OSError as e:
        err("Cannot read: " + str(e)); return
    if kind_hint in ("exim", "opensmtpd", "sendmail", "postfix-main"):
        guessed = sniff_kind(t.text, p.name)
        if guessed not in ("unknown", kind_hint) and not (kind_hint == "exim" and guessed == "debian-exim"):
            warn("Content looks like '" + guessed + "' — auditing as " + guessed + ".")
            t.kind = guessed
    why = why_unknown(p)
    if why:
        err(f"Not graded: {p} ({why})")
        return
    targets = [t]
    if t.kind == "postfix-main":
        mc = p.parent / "master.cf"
        if path_is_file(mc) and confirm("Also audit " + str(mc) + "?", True):
            targets.append(make_target("postfix-master", mc))
    if t.kind == "exim":
        dc = p.parent / "update-exim4.conf.conf"
        if path_is_file(dc) and confirm("Also audit " + str(dc) + "?", True):
            targets.append(make_target("debian-exim", dc))
    if t.kind == "sendmail":
        ac = p.parent / "access"
        if path_is_file(ac) and confirm("Also audit access map " + str(ac) + "?", True):
            targets.append(make_target("access", ac))
    root = infer_root(p)
    if root:
        info("Resolving referenced secrets under inferred root " + str(root))
    _finish(run_audit(targets, root))

def module_postfix() -> None:
    _single_file("postfix-main", "Postfix — main.cf / master.cf", "/etc/postfix/main.cf")

def module_exim() -> None:
    _single_file("exim", "Exim — exim.conf / exim4.conf / update-exim4.conf.conf", "/etc/exim4/exim4.conf")

def module_opensmtpd() -> None:
    _single_file("opensmtpd", "OpenSMTPD — smtpd.conf", "/etc/mail/smtpd.conf")

def module_sendmail() -> None:
    _single_file("sendmail", "Sendmail — sendmail.mc / sendmail.cf", "/etc/mail/sendmail.mc")

def module_secrets() -> None:
    print_header("Credential & Permission Sweep")
    hint("Checks sasl_passwd maps, sasldb2, OpenSMTPD secrets, Exim passwd(.client), authinfo and")
    hint("TLS private keys referenced from any discovered MTA configuration.")
    root = _ask_path("Root directory", CONFIG.get("default_root", "/"), want_dir=True)
    if not root:
        return
    rep = run_audit(discover(root), root)
    fs = dict(rep)
    fs["findings"] = [f for f in rep["findings"] if f["mta"] == "filesystem" or f["rule"] == "DC004"]
    fs["passed"] = [p for p in rep["passed"] if p["mta"] == "filesystem"]
    fs["counts"] = {s: sum(1 for f in fs["findings"] if f["severity"] == s) for s in SEVERITIES}
    fs["score"], fs["grade"] = compute_score(fs["findings"])
    fs["by_mta"] = {"filesystem": len(fs["findings"])} if fs["findings"] else {}
    _finish(fs)

def module_rules() -> None:
    print_header("Rule Catalogue")
    opts = {"1": "All", "2": "Postfix", "3": "Exim", "4": "Debian Exim", "5": "OpenSMTPD",
            "6": "Sendmail", "7": "Filesystem"}
    ch = menu_choice(opts, "Filter")
    if not ch:
        return
    mta = {"1": None, "2": "postfix", "3": "exim", "4": "debian-exim", "5": "opensmtpd",
           "6": "sendmail", "7": "filesystem"}[ch]
    render_rules(mta)

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. PF003)")
    if rid:
        explain_rule(rid)

def module_templates() -> None:
    print_header("Hardened Reference Snippets")
    opts = {"1": "Postfix", "2": "Exim", "3": "OpenSMTPD", "4": "Sendmail", "5": "All"}
    ch = menu_choice(opts, "MTA")
    if not ch:
        return
    mta = {"1": "postfix", "2": "exim", "3": "opensmtpd", "4": "sendmail", "5": "all"}[ch]
    text = hardened_template(mta)
    print()
    for ln in text.splitlines():
        print("  " + (color(ln, C.DIM) if ln.startswith("#") else color(ln, C.WHITE)))
    warn("Adapt hostnames, networks and certificate paths before deploying.")
    offer_save(text, "osmtpx-hardened-" + mta + ".conf")
    offer_clipboard(text)

def module_last() -> None:
    if not _LAST_REPORT:
        warn("No audit has been run in this session yet."); return
    print_header("Last Report — compact view & export")
    min_sev = norm_sev(CONFIG.get("min_severity"), "info")
    render_compact(_LAST_REPORT, min_sev)
    offer_export(_LAST_REPORT, min_sev)

def module_demo() -> None:
    rc = run_demo(verbose=True)
    if rc != 0:
        err("Self-test FAILED (exit code " + str(rc) + ")")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSmtpX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osmtpx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k in ("min_severity", "fail_on"):
                    nv: Any = norm_sev(v, "")
                    if not nv:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 16 <= nv <= 1048576:
                        raise ValueError("max_file_kb must be 16–1048576")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSmtpX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    per: Dict[str, int] = {}
    for r in RULES.values():
        per[r["mta"]] = per.get(r["mta"], 0) + 1
    for k, n in per.items():
        print(f"  │ {MTAS.get(k, k):<22} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("OSmtpX is strictly offline and read-only: it never connects to a mail server")
    hint("and never modifies the files it audits.")
    hint("Exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 self-test failure.")
