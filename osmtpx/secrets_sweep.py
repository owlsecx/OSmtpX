from __future__ import annotations

from .presence import path_exists, path_is_file
import stat
from pathlib import Path

from .config import CONFIG
from .context import AuditContext
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# FILESYSTEM / SECRETS SWEEP
# ═══════════════════════════════════════════════════════════════

_SECRET_CANDIDATES = [
    "etc/postfix/sasl_passwd", "etc/postfix/sasl_passwd.db", "etc/postfix/sasl_passwd.lmdb",
    "etc/postfix/sasl/sasl_passwd", "etc/postfix/sasl/sasl_passwd.db", "etc/postfix/sasl/sasl_passwd.lmdb",
    "etc/postfix/sasldb2", "etc/sasldb2", "etc/sasl2/sasldb2", "var/spool/postfix/etc/sasldb2",
    "etc/mail/secrets", "etc/mail/authinfo", "etc/mail/authinfo.db", "etc/mail/sasldb2",
    "etc/exim4/passwd", "etc/exim4/passwd.client", "etc/exim/passwd", "etc/exim/passwd.client",
    "etc/smtpd/secrets", "etc/opensmtpd/secrets", "usr/local/etc/mail/secrets",
]

def _mode_str(st_mode: int) -> str:
    return stat.filemode(st_mode) + " (" + oct(st_mode & 0o7777) + ")"

def check_secret_file(ctx: AuditContext, real: Path, display: str, kind: str, by: str = "") -> None:
    try:
        stt = real.stat()
    except OSError:
        return
    if not stat.S_ISREG(stt.st_mode):
        return
    mode = stt.st_mode
    ev = display + "  " + _mode_str(mode) + "  uid=" + str(stt.st_uid) + " gid=" + str(stt.st_gid)
    via = (" Referenced by " + by + ".") if by else ""
    if kind == "key":
        if mode & stat.S_IROTH:
            ctx.add("FS004", None, 0, ev, RULES["FS004"]["description"] + via, path=display)
        elif mode & stat.S_IWOTH:
            ctx.add("FS002", None, 0, ev, path=display)
        else:
            ctx.ok("filesystem", "private key not world-accessible", display)
        return
    if mode & stat.S_IROTH:
        ctx.add("FS001", None, 0, ev, RULES["FS001"]["description"] + via, path=display)
    if mode & stat.S_IWOTH:
        ctx.add("FS002", None, 0, ev, path=display)
    if not (mode & (stat.S_IROTH | stat.S_IWOTH)):
        if (mode & stat.S_IRGRP) and stt.st_gid != 0 and display.split("/")[-1].startswith("sasl_passwd"):
            ctx.add("FS005", None, 0, ev, path=display)
        else:
            ctx.ok("filesystem", "credential file not world-accessible", display)

def sweep_filesystem(ctx: AuditContext) -> None:
    if not CONFIG.get("check_perms", True):
        return
    done: set = set()
    for t in ctx.targets:
        for part in t.parts:
            try:
                if part and path_exists(part):
                    m = part.stat().st_mode
                    if m & stat.S_IWOTH:
                        ctx.add("FS003", None, 0, str(part) + "  " + _mode_str(m), path=str(part))
            except OSError:
                pass
    if ctx.root is not None:
        for rel in _SECRET_CANDIDATES:
            real = ctx.root / rel
            if path_is_file(real):
                done.add(str(real))
                check_secret_file(ctx, real, "/" + rel, "secret")
    if not CONFIG.get("follow_refs", True):
        return
    for path, (kind, by) in sorted(ctx.refs.items()):
        real = ctx.resolve(path)
        if real is None:
            continue
        cands = [real]
        if kind == "secret":
            cands += [Path(str(real) + ext) for ext in (".db", ".lmdb", ".cdb")]
        found = False
        for c in cands:
            if path_is_file(c):
                found = True
                if str(c) not in done:
                    done.add(str(c))
                    disp = "/" + str(c.relative_to(ctx.root)) if ctx.root and \
                        str(c).startswith(str(ctx.root)) else str(c)
                    check_secret_file(ctx, c, disp, "key" if kind == "key" else "secret", by)
        if not found and kind == "secret-smarthost":
            ctx.add("DC004", None, 0, path + " (dc_smarthost set, file not found under root)", path=path)
        elif not found and kind in ("secret", "key"):
            ctx.add("FS006", None, 0, path + " (referenced by " + by + ")", path=path)
