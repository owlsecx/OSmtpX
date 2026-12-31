from __future__ import annotations

from .recognise import why_unknown
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .colours import _strip_ansi
import io
import contextlib
from .presence import path_is_dir, path_is_file
import argparse
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .colours import no_color, set_no_color
from .config import CONFIG
from .context import Target
from .discovery import discover, infer_root, make_target, run_audit, sniff_kind
from .exporters import EXPORTERS
from .findings import MTAS, norm_sev, sev_at_least
from .identity import __version__
from .render import render_compact, render_report
from .rules_view import explain_rule, render_rules, rules_text
from .templates import _TEMPLATE_MAP, hardened_template, run_demo

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSmtpX --scan                                   audit this host (root /)
  OSmtpX --root /mnt/image --min-severity medium  audit a mounted image
  OSmtpX --main-cf /etc/postfix/main.cf --master-cf /etc/postfix/master.cf
  OSmtpX --exim /etc/exim4/exim4.conf --debian-exim /etc/exim4/update-exim4.conf.conf
  OSmtpX --smtpd /etc/mail/smtpd.conf --fail-on high
  OSmtpX --root / --sarif osmtpx.sarif --json osmtpx.json --md report.md
  OSmtpX --list-rules        OSmtpX --explain PF003     OSmtpX --template postfix
  OSmtpX --root /mnt/image -o report.html --accept accepted.json
  OSmtpX --root /mnt/image --baseline old.json    what is new, what was resolved
  OSmtpX --demo                                   self-test (exit 3 on missed detection)

exit codes: 0 ok · 1 error/no input · 2 findings ≥ --fail-on · 3 self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _cli_targets(args: argparse.Namespace) -> Tuple[List[Target], Optional[Path], List[str]]:
    targets: List[Target] = []
    errors: List[str] = []
    root: Optional[Path] = None
    if args.root:
        root = Path(args.root).expanduser()
        if not path_is_dir(root):
            errors.append("root is not a directory: " + str(root))
        else:
            targets.extend(discover(root))
    elif args.scan and not any((args.main_cf, args.master_cf, args.exim, args.debian_exim,
                                args.smtpd, args.sendmail, args.access)):
        root = Path(CONFIG.get("default_root", "/")).expanduser()
        targets.extend(discover(root))
    singles = [("postfix-main", args.main_cf), ("postfix-master", args.master_cf), ("exim", args.exim),
               ("debian-exim", args.debian_exim), ("opensmtpd", args.smtpd), ("sendmail", args.sendmail),
               ("access", args.access)]
    for kind, val in singles:
        for path in (val or []):
            p = Path(path).expanduser()
            if not path_is_file(p):
                errors.append("not a file: " + str(p)); continue
            try:
                t = make_target(kind, p)
            except OSError as e:
                errors.append(str(p) + ": " + str(e)); continue
            if kind == "exim" and sniff_kind(t.text, p.name) == "debian-exim":
                t.kind = "debian-exim"
            if any(x.real and x.real.resolve() == p.resolve() for x in targets):
                continue
            targets.append(t)
            if root is None:
                root = infer_root(p)
    return targets, root, errors

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSmtpX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OSmtpX — offline SMTP/MTA configuration auditor (Postfix, Exim, OpenSMTPD, Sendmail)")
    g_in = parser.add_argument_group("input")
    g_in.add_argument("--root", metavar="DIR", help="discover MTA configs under DIR (e.g. / or a mounted image)")
    g_in.add_argument("--scan", action="store_true", help="scan default_root (/) when no other input given")
    g_in.add_argument("--main-cf", metavar="FILE", action="append", help="Postfix main.cf")
    g_in.add_argument("--master-cf", metavar="FILE", action="append", help="Postfix master.cf")
    g_in.add_argument("--exim", metavar="FILE", action="append", help="Exim configuration file")
    g_in.add_argument("--debian-exim", metavar="FILE", action="append", help="Debian update-exim4.conf.conf")
    g_in.add_argument("--smtpd", metavar="FILE", action="append", help="OpenSMTPD smtpd.conf")
    g_in.add_argument("--sendmail", metavar="FILE", action="append", help="sendmail.mc / sendmail.cf excerpt")
    g_in.add_argument("--access", metavar="FILE", action="append", help="Sendmail access map (text)")
    g_out = parser.add_argument_group("output")
    g_out.add_argument("--min-severity", metavar="SEV", help="hide findings below SEV (critical|high|medium|low|info)")
    g_out.add_argument("--fail-on", metavar="SEV", help="exit 2 if any finding ≥ SEV")
    g_out.add_argument("--format", choices=list(EXPORTERS), help="print report to stdout in this format")
    g_out.add_argument("-o", "--output", metavar="FILE", help="write --format output to FILE")
    g_out.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    g_out.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    g_out.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    for k in EXPORTERS:
        g_out.add_argument("--" + k, metavar="FILE", dest="export_" + k, help="also export " + k.upper() + " to FILE")
    g_out.add_argument("-q", "--quiet", action="store_true", help="compact table, no passed checks")
    g_out.add_argument("--no-perms", action="store_true", help="skip filesystem permission sweep")
    g_out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    g_misc = parser.add_argument_group("misc")
    g_misc.add_argument("--list-rules", nargs="?", const="all", metavar="MTA", help="list rules (optionally by MTA)")
    g_misc.add_argument("--explain", metavar="RULE", help="show details for a rule ID")
    g_misc.add_argument("--template", metavar="MTA", choices=list(_TEMPLATE_MAP) + ["all"],
                        help="print a hardened reference config (postfix|exim|opensmtpd|sendmail|all)")
    g_misc.add_argument("--demo", action="store_true", help="run the built-in self-test")
    g_misc.add_argument("--version", action="version", version=f"OSmtpX {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    min_sev = norm_sev(args.min_severity or CONFIG.get("min_severity"), "")
    if not min_sev:
        parser.error("--min-severity must be one of critical, high, medium, low, info")
    fail_on = None
    if args.fail_on:
        fail_on = norm_sev(args.fail_on, "")
        if not fail_on or fail_on == "pass":
            parser.error("--fail-on must be one of critical, high, medium, low, info")

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.list_rules:
        mta = None if args.list_rules == "all" else args.list_rules.lower()
        if mta and mta not in MTAS:
            parser.error("unknown MTA for --list-rules: " + mta + " (" + ", ".join(MTAS) + ")")
        if sys.stdout.isatty() and not no_color():
            render_rules(mta)
        else:
            print(rules_text(mta))
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template:
        print(hardened_template(args.template), end="")
        return 0

    targets, root, errors = _cli_targets(args)
    for e in errors:
        print("[ERROR] " + e, file=sys.stderr)
    if not targets:
        if errors:
            return 1
        if not (args.root or args.scan):
            parser.print_help()
            return 0
        print("[!] no MTA configuration files found", file=sys.stderr)
        return 1

    named = {str(Path(p).expanduser()) for v in (args.main_cf, args.master_cf, args.exim, args.debian_exim, args.smtpd,
                                                 args.sendmail, args.access) for p in v or []}
    skipped = {str(t.real): why for t in targets if t.real for why in [why_unknown(t.real)] if why}
    for p, why in skipped.items():
        print(("[ERROR] " if p in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    targets = [t for t in targets if str(t.real) not in skipped]
    if not targets:
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = run_audit(targets, root)
    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["notes"] += denied_notes()
    rep["min_severity"] = min_sev
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 1 if errors or any(p in named for p in skipped) else 0
    for k in EXPORTERS:
        dest = getattr(args, "export_" + k)
        if dest:
            fn, _ext = EXPORTERS[k]
            if _emit(fn(rep, min_sev), dest) != 0:
                rc = 1
    if args.format or args.output:
        fn, _ext = EXPORTERS[fmt]
        if _emit(fn(rep, min_sev), args.output) != 0:
            rc = 1
    elif args.quiet:
        render_compact(rep, min_sev)
    else:
        render_report(rep, min_sev)
    if fail_on:
        hits = [f for f in rep["findings"] if sev_at_least(f["severity"], fail_on)]
        if hits:
            print("[FAIL] " + str(len(hits)) + " finding(s) at or above '" + fail_on + "'", file=sys.stderr)
            return 2
    return rc
