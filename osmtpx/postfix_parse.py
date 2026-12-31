from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .net_breadth import split_tokens

# ═══════════════════════════════════════════════════════════════
# POSTFIX PARSERS
# ═══════════════════════════════════════════════════════════════

def parse_postfix_main(text: str) -> Dict[str, Tuple[str, int]]:
    """main.cf → {param: (raw value, line)}. Last definition wins (as in Postfix)."""
    params: Dict[str, Tuple[str, int]] = {}
    cur: Optional[str] = None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            # blank lines and comments end nothing in Postfix but we keep continuation simple
            if not raw.strip():
                cur = None
            continue
        if raw[:1] in (" ", "\t") and cur:
            v, ln = params[cur]
            params[cur] = ((v + " " + raw.strip()).strip(), ln)
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*)$", raw.strip())
        if m:
            cur = m.group(1)
            params[cur] = (m.group(2).strip(), i)
        else:
            cur = None
    return params

_PF_DEFAULTS: Dict[str, str] = {
    "myhostname": "host.example", "mydomain": "example", "myorigin": "$myhostname",
    "mail_name": "Postfix", "mail_version": "3.x", "mydestination": "$myhostname, localhost",
}

def pf_raw(p: Dict[str, Tuple[str, int]], key: str) -> Optional[str]:
    return p[key][0] if key in p else None

def pf_line(p: Dict[str, Tuple[str, int]], key: str) -> int:
    return p[key][1] if key in p else 0

def pf_expand(p: Dict[str, Tuple[str, int]], value: str, depth: int = 0) -> str:
    if depth > 6 or "$" not in value:
        return value
    def rep(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2)
        if name in p:
            return pf_expand(p, p[name][0], depth + 1)
        if name in _PF_DEFAULTS and name not in ("mail_version", "mail_name"):
            return _PF_DEFAULTS[name]
        return m.group(0)
    return re.sub(r"\$\{([A-Za-z0-9_]+)\}|\$([A-Za-z0-9_]+)", rep, value)

def pf_get(p: Dict[str, Tuple[str, int]], key: str, default: str = "") -> str:
    v = pf_raw(p, key)
    if v is None:
        return default
    return pf_expand(p, v)

def pf_bool(p: Dict[str, Tuple[str, int]], key: str, default: bool) -> bool:
    v = pf_get(p, key, "yes" if default else "no").strip().lower()
    return v in ("yes", "true", "1", "on")

def _master_tokens(cmdline: str) -> List[str]:
    """Tokenise a master.cf command, keeping '{ … }' groups as one token."""
    toks: List[str] = []
    i, n = 0, len(cmdline)
    while i < n:
        if cmdline[i].isspace():
            i += 1; continue
        if cmdline[i] == "{":
            j = cmdline.find("}", i)
            j = n if j < 0 else j + 1
            toks.append(cmdline[i:j]); i = j; continue
        j = i
        while j < n and not cmdline[j].isspace():
            j += 1
        toks.append(cmdline[i:j]); i = j
    return toks

def parse_postfix_master(text: str) -> Dict[str, Any]:
    """master.cf → {'services': [...], 'commented': [names]}."""
    services: List[Dict[str, Any]] = []
    commented: List[str] = []
    cur: Optional[Dict[str, Any]] = None
    lines = text.splitlines()
    for i, raw in enumerate(lines, 1):
        if not raw.strip():
            cur = None; continue
        if raw.lstrip().startswith("#"):
            m = re.match(r"^#\s*([A-Za-z0-9_.:\[\]-]+)\s+(inet|unix|unix-dgram|fifo|pass)\s", raw)
            if m:
                commented.append(m.group(1))
            if raw[:1] == "#":
                cur = None
            continue
        if raw[:1] in (" ", "\t"):
            if cur is not None:
                cur["cmd"] += " " + raw.strip()
            continue
        f = raw.split(None, 7)
        if len(f) < 8:
            cur = None; continue
        cur = {"name": f[0], "type": f[1], "private": f[2], "unpriv": f[3], "chroot": f[4],
               "wakeup": f[5], "maxproc": f[6], "cmd": f[7], "line": i}
        services.append(cur)
    for s in services:
        toks = _master_tokens(s["cmd"])
        s["command"] = toks[0] if toks else ""
        s["args"] = toks[1:]
        ov: Dict[str, str] = {}
        k = 0
        args = s["args"]
        while k < len(args):
            a = args[k]
            val = None
            if a == "-o" and k + 1 < len(args):
                val = args[k + 1]; k += 1
            elif a.startswith("-o") and len(a) > 2:
                val = a[2:]
            if val is not None:
                val = val.strip()
                if val.startswith("{") and val.endswith("}"):
                    val = val[1:-1].strip()
                if "=" in val:
                    kk, _, vv = val.partition("=")
                    ov[kk.strip()] = vv.strip()
            k += 1
        s["overrides"] = ov
        s["verbose"] = "-v" in args
        port = s["name"].rsplit(":", 1)[-1]
        s["port"] = {"smtp": "25", "submission": "587", "smtps": "465",
                     "submissions": "465"}.get(port, port)
    return {"services": services, "commented": commented}

def pf_list_blocks(value: Optional[str]) -> Tuple[bool, bool]:
    """
    Evaluate a restriction list.
    Returns (blocks_unauth_relay, bare_permit_before_check).
    """
    if value is None:
        return False, False
    for tok in split_tokens(value.lower()):
        if tok in ("reject_unauth_destination", "defer_unauth_destination", "check_relay_domains"):
            return True, False
        if tok == "permit":
            return False, True
    return False, False
