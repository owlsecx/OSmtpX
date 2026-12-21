from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# OPENSMTPD PARSER
# ═══════════════════════════════════════════════════════════════

def _smtpd_split(line: str) -> List[str]:
    spaced = ""
    q: Optional[str] = None
    for ch in line:
        if q:
            spaced += ch
            if ch == q:
                q = None
            continue
        if ch in "\"'":
            q = ch; spaced += ch; continue
        if ch in "{},":
            spaced += " " + ch + " "
        else:
            spaced += ch
    try:
        lx = shlex.shlex(spaced, posix=True)
        lx.whitespace_split = True
        lx.commenters = "#"
        return list(lx)
    except ValueError:
        return spaced.split()

def parse_opensmtpd(text: str) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {"macros": {}, "tables": {}, "pki": {}, "listens": [], "actions": {},
                           "matches": [], "legacy": [], "options": []}
    stmts: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not buf:
            if not st or st.startswith("#"):
                continue
            start, buf = i, st
        else:
            buf += " " + st
        if buf.endswith("\\"):
            buf = buf[:-1]; continue
        stmts.append((start, buf)); buf = ""
    if buf:
        stmts.append((start, buf))
    for ln, s in stmts:
        mm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", s)
        if mm and not s.startswith(("table", "listen", "match", "action", "pki")):
            v = mm.group(2).strip().strip("\"'")
            cfg["macros"][mm.group(1)] = v
            continue
        for name, val in cfg["macros"].items():
            s = s.replace("$" + name, val)
        toks = _smtpd_split(s)
        if not toks:
            continue
        head = toks[0].lower()
        if head == "table" and len(toks) >= 3:
            name = toks[1]
            if toks[2] == "{":
                items = [t for t in toks[3:] if t not in ("{", "}", ",")]
                cfg["tables"][name] = {"type": "inline", "items": items, "line": ln, "path": ""}
            else:
                spec = toks[2]
                path = spec.split(":", 1)[1] if ":" in spec else spec
                cfg["tables"][name] = {"type": spec.split(":", 1)[0] if ":" in spec else "file",
                                       "items": [], "line": ln, "path": path}
        elif head == "pki" and len(toks) >= 4:
            p = cfg["pki"].setdefault(toks[1], {"line": ln})
            if toks[2] in ("cert", "key", "dhe", "ca"):
                p[toks[2]] = toks[3]
        elif head == "listen" and len(toks) >= 3 and toks[1] == "on":
            cfg["listens"].append({"iface": toks[2], "opts": toks[3:], "line": ln, "text": s})
        elif head == "action" and len(toks) >= 3:
            cfg["actions"][toks[1]] = {"tokens": toks[2:], "line": ln}
        elif head == "match":
            cfg["matches"].append({"tokens": toks[1:], "line": ln, "text": s})
        elif head in ("accept", "reject"):
            cfg["legacy"].append({"verb": head, "tokens": toks[1:], "line": ln, "text": s})
        else:
            cfg["options"].append({"tokens": toks, "line": ln, "text": s})
    return cfg

def _smtpd_opt(opts: List[str], name: str) -> Optional[str]:
    for i, t in enumerate(opts):
        if t == name and i + 1 < len(opts):
            return opts[i + 1]
    return None

_LOOPBACK_IFACES = {"lo", "lo0", "localhost", "127.0.0.1", "::1", "socket"}
