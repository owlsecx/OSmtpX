from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# EXIM PARSER
# ═══════════════════════════════════════════════════════════════

_EXIM_VERBS = ("accept", "deny", "require", "drop", "defer", "discard", "warn")

def _exim_logical_lines(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not buf:
            if not st or st.startswith("#"):
                continue
            start, buf = i, st
        else:
            if st.startswith("#"):
                continue
            buf += " " + st
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            continue
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def parse_exim(text: str) -> Dict[str, Any]:
    """Parse an Exim run-time configuration into main options, lists, ACLs, authenticators."""
    cfg: Dict[str, Any] = {"main": {}, "macros": {}, "lists": {}, "acls": {},
                           "authenticators": [], "routers": [], "sections": []}
    section = "main"
    cur_acl: Optional[str] = None
    cur_auth: Optional[Dict[str, Any]] = None
    cur_router: Optional[Dict[str, Any]] = None
    for ln, line in _exim_logical_lines(text):
        if line.startswith("."):
            continue                                   # .ifdef / .endif / .include
        m = re.match(r"^begin\s+(\w+)", line, re.I)
        if m:
            section = m.group(1).lower()
            cfg["sections"].append(section)
            cur_acl = None; cur_auth = None; cur_router = None
            continue
        mm = re.match(r"^([A-Z][A-Z0-9_]*)\s*==?\s*(.*)$", line)
        if mm:
            cfg["macros"][mm.group(1)] = (mm.group(2).strip(), ln)
            continue
        if section == "main":
            ml = re.match(r"^(hostlist|domainlist|addresslist|localpartlist)\s+(_?\w+)\s*=\s*(.*)$", line)
            if ml:
                cfg["lists"][ml.group(2)] = (ml.group(1), ml.group(3).strip(), ln)
                continue
            mo = re.match(r"^(?:hide\s+)?([a-z_][a-z0-9_]*)\s*=\s*(.*)$", line)
            if mo:
                cfg["main"][mo.group(1)] = (mo.group(2).strip(), ln)
                continue
            mb = re.match(r"^(no_|not_)?([a-z_][a-z0-9_]*)$", line)
            if mb:
                cfg["main"][mb.group(2)] = ("false" if mb.group(1) else "true", ln)
            continue
        if section == "acl":
            mn = re.match(r"^([A-Za-z0-9_]+):\s*$", line)
            if mn:
                cur_acl = mn.group(1)
                cfg["acls"][cur_acl] = []
                continue
            if cur_acl is None:
                continue
            words = line.split(None, 1)
            verb = words[0].lower() if words else ""
            if verb in _EXIM_VERBS:
                stmt = {"verb": verb, "conds": [], "line": ln, "text": line}
                rest = words[1] if len(words) > 1 else ""
                if rest:
                    _exim_add_cond(stmt, rest)
                cfg["acls"][cur_acl].append(stmt)
            elif cfg["acls"][cur_acl]:
                stmt = cfg["acls"][cur_acl][-1]
                _exim_add_cond(stmt, line)
                stmt["text"] += "  " + line
            continue
        if section in ("authenticators", "routers", "transports"):
            mn = re.match(r"^([A-Za-z0-9_]+):\s*$", line)
            if mn:
                item = {"name": mn.group(1), "opts": {}, "line": ln}
                if section == "authenticators":
                    cur_auth = item; cfg["authenticators"].append(item)
                elif section == "routers":
                    cur_router = item; cfg["routers"].append(item)
                else:
                    cur_auth = None; cur_router = None
                continue
            mo = re.match(r"^([a-z_][a-z0-9_]*)\s*=\s*(.*)$", line)
            holder = cur_auth if section == "authenticators" else cur_router
            if mo and holder is not None:
                holder["opts"][mo.group(1)] = (mo.group(2).strip(), ln)
    return cfg

def _exim_add_cond(stmt: Dict[str, Any], text: str) -> None:
    m = re.match(r"^(!?\s*[a-z_]+)\s*=\s*(.*)$", text.strip())
    if m:
        stmt["conds"].append((m.group(1).replace(" ", "").lower(), m.group(2).strip()))
    else:
        stmt["conds"].append((text.strip().lower(), ""))

def exim_expand_macros(cfg: Dict[str, Any], value: str, extra: Optional[Dict[str, str]] = None) -> str:
    macros = {k: v[0] for k, v in cfg.get("macros", {}).items()}
    if extra:
        macros.update(extra)
    if not macros or not value:
        return value
    names = sorted(macros, key=len, reverse=True)
    for _ in range(5):
        new = value
        for n in names:
            new = re.sub(r"\b" + re.escape(n) + r"\b", lambda _m, _n=n: macros[_n], new)
        if new == value:
            break
        value = new
    return value

def exim_opt(cfg: Dict[str, Any], key: str) -> Optional[str]:
    v = cfg["main"].get(key)
    if v is None:
        return None
    return exim_expand_macros(cfg, v[0], cfg.get("_dc_macros"))

def exim_line(cfg: Dict[str, Any], key: str) -> int:
    v = cfg["main"].get(key)
    return v[1] if v else 0
