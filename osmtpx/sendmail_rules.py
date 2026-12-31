from __future__ import annotations

import re
from typing import Any, Dict

from .context import AuditContext, Target
from .net_breadth import classify_network, weak_cipher_terms

# ═══════════════════════════════════════════════════════════════
# SENDMAIL RULE ENGINE
# ═══════════════════════════════════════════════════════════════

def audit_sendmail(t: Target, ctx: AuditContext) -> None:
    cfg: Dict[str, Any] = t.parsed
    M = "sendmail"
    opts = cfg["options"]
    feats = {f[0]: f for f in cfg["features"]}
    po = opts.get("PrivacyOptions", ("authwarnings", 0))
    pol = [x.strip().lower() for x in re.split(r"[,\s]+", po[0]) if x.strip()]
    goaway = "goaway" in pol
    if not (goaway or "novrfy" in pol):
        ctx.add("SM001", t, po[1], "PrivacyOptions = " + po[0] + ("" if po[1] else " (default)"))
    if not (goaway or "noexpn" in pol):
        ctx.add("SM002", t, po[1], "PrivacyOptions = " + po[0] + ("" if po[1] else " (default)"))
    if goaway or ("novrfy" in pol and "noexpn" in pol):
        ctx.ok(M, "VRFY/EXPN disabled", t.display)
    if "promiscuous_relay" in feats:
        f = feats["promiscuous_relay"]
        ctx.add("SM003", t, f[2], "FEATURE(`promiscuous_relay')")
    for name in ("relay_based_on_MX", "loose_relay_check", "relay_local_from", "relay_mail_from"):
        if name in feats:
            ctx.add("SM004", t, feats[name][2], "FEATURE(`" + name + "')")
    for name in ("accept_unresolvable_domains", "accept_unqualified_senders"):
        if name in feats:
            ctx.add("SM009", t, feats[name][2], "FEATURE(`" + name + "')")
    if "authinfo" in feats:
        arg = feats["authinfo"][1]
        m = re.search(r"(/[\w./-]+)", arg)
        ctx.ref(m.group(1) if m else "/etc/mail/authinfo", "secret", t.display + ":authinfo")
    # AUTH
    mechs = (cfg["trust_auth"][0] if cfg["trust_auth"] else "") + " " + opts.get("AuthMechanisms", ("", 0))[0]
    plain = re.search(r"\b(PLAIN|LOGIN)\b", mechs, re.I)
    ao = opts.get("AuthOptions", ("", 0))
    if plain and "p" not in re.split(r"[,\s]+", ao[0]):
        ctx.add("SM005", t, ao[1] or (cfg["trust_auth"][1] if cfg["trust_auth"] else 0),
                "AuthOptions = " + (ao[0] or "(unset)") + " ; mechanisms: " + mechs.strip())
    # TLS
    cert = opts.get("ServerCertFile")
    key = opts.get("ServerKeyFile")
    if not cert or not cert[0].strip():
        ctx.add("SM008", t, 0, "ServerCertFile/confSERVER_CERT unset")
    else:
        ctx.ok(M, "STARTTLS certificate configured", t.display)
        if key and key[0].strip().startswith("/"):
            ctx.ref(key[0].strip(), "key", t.display + ":ServerKeyFile")
        sso = opts.get("ServerSSLOptions")
        if sso is None or not re.search(r"\+SSL_OP_NO_TLSv1\b", sso[0]):
            ctx.add("SM011", t, sso[1] if sso else 0,
                    "ServerSSLOptions = " + (sso[0] if sso else "(unset)"))
    sso = opts.get("ServerSSLOptions", ("", 0))
    bad = re.findall(r"-SSL_OP_NO_(SSLv2|SSLv3|TLSv1)\b", sso[0])
    cl = opts.get("CipherList", ("", 0))
    weak = weak_cipher_terms(cl[0])
    if bad or weak:
        ctx.add("SM007", t, sso[1] or cl[1],
                ("ServerSSLOptions = " + sso[0] + " " if bad else "") + ("CipherList = " + cl[0] if weak else ""),
                "Enables: " + ", ".join(["-SSL_OP_NO_" + b for b in bad] + weak) + ".")
    gm = opts.get("SmtpGreetingMessage")
    if gm and re.search(r"\$v|\$Z|\$\{?version", gm[0]):
        ctx.add("SM006", t, gm[1], "SmtpGreetingMessage = " + gm[0])
    elif gm is None and cfg["format"] == "mc":
        ctx.add("SM006", t, 0, "confSMTP_LOGIN_MSG unset (default '$j Sendmail $v/$Z; $b')",
                severity="low")

def audit_access_map(t: Target, ctx: AuditContext) -> None:
    for key, val, ln in t.parsed:
        if "RELAY" not in val.upper():
            continue
        k = key
        tag = ""
        if ":" in key and not re.match(r"^[0-9A-Fa-f:]+$", key) and not key.lower().startswith("ipv6:"):
            tag, _, k = key.partition(":")
        if tag.lower() in ("from",):
            ctx.add("SM010", t, ln, key + " " + val, "Relay granted on a forgeable envelope sender.")
            continue
        if tag.lower() in ("", "connect"):
            lvl, why = classify_network(k)
            if lvl in ("world", "huge", "large"):
                ctx.add("SM010", t, ln, key + " " + val, "Key " + k + ": " + why + ".",
                        severity="critical" if lvl in ("world", "huge") else "high")
