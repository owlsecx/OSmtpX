from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .context import AuditContext, Target
from .net_breadth import classify_network, weak_cipher_terms
from .opensmtpd_parse import _LOOPBACK_IFACES, _smtpd_opt

# ═══════════════════════════════════════════════════════════════
# OPENSMTPD RULE ENGINE
# ═══════════════════════════════════════════════════════════════

def _smtpd_source_breadth(cfg: Dict[str, Any], toks: List[str]) -> Tuple[str, str]:
    """Return (level, label) for the 'from …' clause of a match rule."""
    if "from" not in toks:
        return "ok", "local"
    i = toks.index("from")
    nxt = toks[i + 1] if i + 1 < len(toks) else ""
    neg = nxt == "!"
    if neg:
        return "ok", "negated"
    if nxt == "any":
        return "world", "from any"
    if nxt in ("local", "socket", "auth", "mail-from", "rdns"):
        return "ok", "from " + nxt
    if nxt == "src" and i + 2 < len(toks):
        src = toks[i + 2]
        items: List[str] = []
        if src.startswith("<") and src.endswith(">"):
            tb = cfg["tables"].get(src[1:-1])
            items = tb["items"] if tb else []
        else:
            items = [src]
        worst, label = "ok", "src " + src
        rank = {"ok": 0, "unknown": 0, "large": 1, "huge": 2, "world": 3}
        for it in items:
            lvl, why = classify_network(it.split("=")[0].strip())
            if rank.get(lvl, 0) > rank.get(worst, 0):
                worst, label = lvl, "src " + it + " (" + why + ")"
        return worst, label
    return "ok", "from " + nxt

def audit_opensmtpd(t: Target, ctx: AuditContext) -> None:
    cfg: Dict[str, Any] = t.parsed
    M = "opensmtpd"
    for name, pk in cfg["pki"].items():
        if pk.get("key"):
            ctx.ref(pk["key"], "key", t.display + ":pki " + name)
    for name, tb in cfg["tables"].items():
        if tb["path"].startswith("/"):
            kind = "secret" if re.search(r"secret|passw|cred|auth", name + tb["path"], re.I) else "table"
            if kind == "secret":
                ctx.ref(tb["path"], "secret", t.display + ":table " + name)
        if tb["type"] == "inline" and any("=" in it for it in tb["items"]) and \
                re.search(r"secret|passw|cred|auth|user", name, re.I):
            ctx.add("OS009", t, tb["line"], "table " + name + " { … " + str(len(tb["items"])) + " entries … }")
    auth_tables = set()
    for lst in cfg["listens"]:
        o = lst["opts"]
        for flag in ("auth", "auth-optional"):
            v = _smtpd_opt(o, flag)
            if v and v.startswith("<"):
                auth_tables.add(v.strip("<>"))
    for name in auth_tables:
        tb = cfg["tables"].get(name)
        if tb and tb["path"].startswith("/"):
            ctx.ref(tb["path"], "secret", t.display + ":auth table " + name)

    for lst in cfg["listens"]:
        o = lst["opts"]
        iface = lst["iface"]
        public = iface.lower() not in _LOOPBACK_IFACES and not iface.startswith("127.")
        tls = "tls" in o
        tls_req = "tls-require" in o
        smtps = "smtps" in o
        auth = "auth" in o or "auth-optional" in o
        port = _smtpd_opt(o, "port") or ("465" if smtps else "25")
        port = {"submission": "587", "smtps": "465", "smtp": "25"}.get(port, port)
        if public and not (tls or tls_req or smtps):
            ctx.add("OS001", t, lst["line"], lst["text"])
        elif public:
            ctx.ok(M, "listener on " + iface + ":" + port + " offers TLS", t.display)
        if (tls or tls_req or smtps) and not _smtpd_opt(o, "pki") and not cfg["pki"]:
            ctx.add("OS005", t, lst["line"], lst["text"])
        if auth and not (tls_req or smtps):
            ctx.add("OS002", t, lst["line"], lst["text"],
                    severity="critical" if not tls else "high")
        if auth and port == "25" and public:
            ctx.add("OS008", t, lst["line"], lst["text"])
        if port == "587" and tls and not tls_req:
            ctx.add("OS007", t, lst["line"], lst["text"])
        protos = _smtpd_opt(o, "protocols") or ""
        ciphers = _smtpd_opt(o, "ciphers") or ""
        weak = [p for p in re.split(r"[,:\s]+", protos.lower()) if p in ("tlsv1.0", "tlsv1.1", "tlsv1", "all", "legacy")]
        weak += weak_cipher_terms(ciphers)
        if ciphers.lower() in ("all", "legacy", "compat", "insecure"):
            weak.append(ciphers)
        if weak:
            ctx.add("OS006", t, lst["line"], lst["text"], "Enables: " + ", ".join(weak) + ".")
    for opt in cfg["options"]:
        toks = opt["tokens"]
        if toks and toks[0] in ("ciphers", "protocols") or (len(toks) > 1 and toks[0] == "smtp"
                                                            and toks[1] == "ciphers"):
            val = toks[-1]
            weak = weak_cipher_terms(val) + [p for p in re.split(r"[,:\s]+", val.lower())
                                             if p in ("tlsv1.0", "tlsv1.1", "legacy", "all")]
            if weak:
                ctx.add("OS006", t, opt["line"], opt["text"], "Enables: " + ", ".join(weak) + ".")

    relay_actions = {n for n, a in cfg["actions"].items() if "relay" in a["tokens"]}
    open_found = False
    for m in cfg["matches"]:
        toks = m["tokens"]
        if "action" not in toks:
            continue
        act = toks[toks.index("action") + 1] if toks.index("action") + 1 < len(toks) else ""
        if act not in relay_actions:
            continue
        if "auth" in toks and "!" not in toks[max(0, toks.index("auth") - 1):toks.index("auth")]:
            continue
        lvl, label = _smtpd_source_breadth(cfg, toks)
        dest_any = False
        if "for" in toks:
            j = toks.index("for")
            nxt = toks[j + 1] if j + 1 < len(toks) else ""
            dest_any = nxt == "any" or (nxt == "domain" and j + 2 < len(toks) and toks[j + 2] in ("*", "\"*\""))
        if lvl == "world" and dest_any:
            ctx.add("OS003", t, m["line"], m["text"]); open_found = True
        elif lvl in ("world", "huge", "large") and dest_any:
            ctx.add("OS004", t, m["line"], m["text"], "Source " + label + ".",
                    severity="critical" if lvl == "huge" else "high")
            open_found = True
    for lg in cfg["legacy"]:
        toks = lg["tokens"]
        if lg["verb"] == "accept" and "relay" in toks and "for" in toks:
            src_any = ("from" in toks and toks[toks.index("from") + 1] == "any")
            dst_any = toks[toks.index("for") + 1] == "any"
            if src_any and dst_any and "authenticated" not in toks:
                ctx.add("OS010", t, lg["line"], lg["text"]); open_found = True
    if not open_found and (cfg["matches"] or cfg["legacy"]):
        ctx.ok(M, "no unauthenticated any→any relay rule", t.display)
