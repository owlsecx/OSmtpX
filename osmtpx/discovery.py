from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .context import AuditContext, Target
from .debian_exim import debian_to_macros, parse_debian_exim
from .exim_parse import parse_exim
from .exim_rules import audit_debian_exim, audit_exim
from .opensmtpd_parse import parse_opensmtpd
from .opensmtpd_rules import audit_opensmtpd
from .postfix_parse import parse_postfix_main, parse_postfix_master
from .postfix_rules import audit_postfix_main, audit_postfix_master
from .scoring import build_report
from .secrets_sweep import sweep_filesystem
from .sendmail_parse import parse_access_map, parse_sendmail
from .sendmail_rules import audit_access_map, audit_sendmail
from .ui import warn

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

_DISCOVERY: List[Tuple[str, List[str]]] = [
    ("postfix-main",   ["etc/postfix/main.cf", "usr/local/etc/postfix/main.cf", "opt/postfix/main.cf"]),
    ("postfix-master", ["etc/postfix/master.cf", "usr/local/etc/postfix/master.cf", "opt/postfix/master.cf"]),
    ("exim",           ["etc/exim4/exim4.conf", "etc/exim4/exim4.conf.template", "etc/exim/exim.conf",
                        "etc/exim/configure", "etc/exim.conf", "usr/local/etc/exim/configure",
                        "usr/exim/configure"]),
    ("debian-exim",    ["etc/exim4/update-exim4.conf.conf"]),
    ("opensmtpd",      ["etc/smtpd.conf", "etc/mail/smtpd.conf", "etc/opensmtpd/smtpd.conf",
                        "etc/smtpd/smtpd.conf", "usr/local/etc/mail/smtpd.conf"]),
    ("sendmail",       ["etc/mail/sendmail.mc", "etc/mail/sendmail.cf", "etc/sendmail.cf"]),
    ("access",         ["etc/mail/access"]),
]

def read_text_file(path: Path) -> str:
    limit = int(CONFIG.get("max_file_kb", 4096)) * 1024
    size = path.stat().st_size
    if size > limit:
        raise OSError("file too large (" + str(size) + " bytes > max_file_kb)")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()

def make_target(kind: str, path: Path, display: Optional[str] = None) -> Target:
    text = read_text_file(path)
    return Target(kind, display or str(path), text, real=path)

def discover(root: Path) -> List[Target]:
    targets: List[Target] = []
    for kind, rels in _DISCOVERY:
        for rel in rels:
            p = root / rel
            if path_is_file(p):
                try:
                    targets.append(make_target(kind, p, "/" + rel))
                except OSError as e:
                    warn("Cannot read " + str(p) + ": " + str(e))
                break
        else:
            if kind == "exim":
                confd = root / "etc/exim4/conf.d"
                if path_is_dir(confd):
                    t = load_exim_confd(confd, "/etc/exim4/conf.d")
                    if t:
                        targets.append(t)
    return targets

def load_exim_confd(confd: Path, display: str) -> Optional[Target]:
    """Concatenate a Debian split configuration in update-exim4.conf order."""
    order = ["main", "acl", "router", "transport", "retry", "rewrite", "auth"]
    parts: List[Path] = []
    chunks: List[str] = []
    for sub in order:
        d = confd / sub
        if not path_is_dir(d):
            continue
        for f in sorted(path_entries(d)):
            if path_is_file(f) and not f.name.endswith((".dpkg-old", ".dpkg-dist", ".bak", "~")):
                try:
                    chunks.append(read_text_file(f))
                    parts.append(f)
                except OSError:
                    continue
    if not chunks:
        return None
    t = Target("exim", display + " (split, " + str(len(parts)) + " files)", "\n".join(chunks))
    t.parts = parts
    return t

def infer_root(path: Path) -> Optional[Path]:
    """/x/y/etc/postfix/main.cf → /x/y (used to resolve referenced secrets)."""
    parts = path.resolve().parts
    if "etc" in parts:
        idx = len(parts) - 1 - list(reversed(parts)).index("etc")
        return Path(*parts[:idx]) if idx > 0 else Path("/")
    return None

def parse_target(t: Target) -> None:
    if t.kind == "postfix-main":
        t.parsed = parse_postfix_main(t.text)
    elif t.kind == "postfix-master":
        t.parsed = parse_postfix_master(t.text)
    elif t.kind == "exim":
        t.parsed = parse_exim(t.text)
    elif t.kind == "debian-exim":
        t.parsed = parse_debian_exim(t.text)
    elif t.kind == "opensmtpd":
        t.parsed = parse_opensmtpd(t.text)
    elif t.kind == "sendmail":
        t.parsed = parse_sendmail(t.text)
    elif t.kind == "access":
        t.parsed = parse_access_map(t.text)

def sniff_kind(text: str, name: str = "") -> str:
    """Best-effort detection of a configuration type from its content."""
    n = name.lower()
    if n.endswith("master.cf"):
        return "postfix-master"
    if n.endswith("main.cf"):
        return "postfix-main"
    if "update-exim4" in n or re.search(r"^dc_eximconfig_configtype", text, re.M):
        return "debian-exim"
    if n.endswith((".mc", "sendmail.cf")) or re.search(r"\bFEATURE\s*\(|^O\s+PrivacyOptions", text, re.M):
        return "sendmail"
    if re.search(r"^\s*(listen\s+on|match\s+.*action|action\s+\S+\s+(relay|mbox|maildir|lmtp))", text, re.M):
        return "opensmtpd"
    if re.search(r"^\s*begin\s+(acl|routers)|^\s*acl_smtp_rcpt|^\s*hostlist\s", text, re.M):
        return "exim"
    if re.search(r"^\s*(smtpd_|mynetworks|myhostname|smtp_tls_)", text, re.M):
        return "postfix-main"
    if re.search(r"^\S+\s+inet\s+[ny-]\s+[ny-]", text, re.M):
        return "postfix-master"
    return "unknown"

def run_audit(targets: List[Target], root: Optional[Path] = None) -> Dict[str, Any]:
    ctx = AuditContext(root)
    ctx.targets = targets
    t0 = time.time()
    for t in targets:
        try:
            parse_target(t)
        except Exception as e:                         # parsers must never kill the audit
            ctx.notes.append("parse error in " + t.display + ": " + str(e))
            t.parsed = None
    main_t = next((t for t in targets if t.kind == "postfix-main" and t.parsed is not None), None)
    dc_t = next((t for t in targets if t.kind == "debian-exim" and t.parsed is not None), None)
    for t in targets:
        if t.parsed is None:
            continue
        try:
            if t.kind == "postfix-main":
                audit_postfix_main(t, ctx)
            elif t.kind == "postfix-master":
                audit_postfix_master(t, ctx, main_t.parsed if main_t else None)
            elif t.kind == "exim":
                if dc_t:
                    t.parsed["_dc_macros"] = debian_to_macros(dc_t.parsed)
                audit_exim(t, ctx)
            elif t.kind == "debian-exim":
                audit_debian_exim(t, ctx)
            elif t.kind == "opensmtpd":
                audit_opensmtpd(t, ctx)
            elif t.kind == "sendmail":
                audit_sendmail(t, ctx)
            elif t.kind == "access":
                audit_access_map(t, ctx)
        except Exception as e:
            ctx.notes.append("rule engine error in " + t.display + ": " + str(e))
    sweep_filesystem(ctx)
    return build_report(ctx, time.time() - t0)
