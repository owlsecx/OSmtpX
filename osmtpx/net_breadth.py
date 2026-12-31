from __future__ import annotations

import ipaddress
import re
from typing import List, Tuple

# ═══════════════════════════════════════════════════════════════
# NETWORK BREADTH CLASSIFIER
# ═══════════════════════════════════════════════════════════════

_WORLD_TOKENS = {"*", "0/0", "0.0.0.0/0", "::/0", "[::]/0", "0.0.0.0/0.0.0.0", "all", "any", "0.0.0.0"}

def _strip_brackets(tok: str) -> str:
    tok = tok.strip()
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\](/\d+)?$", tok)
    if m:
        return m.group(1) + (m.group(2) or "")
    return tok

def classify_network(tok: str) -> Tuple[str, str]:
    """
    Classify a host/network token for relay trust.
    Returns (level, reason) where level ∈ world | huge | large | ok | unknown.
    """
    raw = tok.strip().strip(",;").strip()
    if not raw:
        return "ok", "empty"
    neg = raw.startswith("!")
    if neg:
        return "ok", "negated"
    if raw.lower() in _WORLD_TOKENS:
        return "world", "matches every address"
    t = _strip_brackets(raw)
    # Sendmail-style partial octet keys ("10", "192.168", "Connect:1.2")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){0,2}\.?", t):
        octs = [o for o in t.strip(".").split(".") if o]
        t = ".".join(octs + ["0"] * (4 - len(octs))) + "/" + str(8 * len(octs))
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        return "unknown", "not an address"
    if net.prefixlen == 0:
        return "world", "matches every address"
    private = net.is_private or net.is_loopback or net.is_link_local
    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen < 8:
            return ("huge", "/" + str(net.prefixlen) + " spans " + f"{net.num_addresses:,}" + " addresses")
        if not private and net.prefixlen <= 16:
            return "large", "public /" + str(net.prefixlen) + " (" + f"{net.num_addresses:,}" + " addresses)"
    else:
        if net.prefixlen < 16:
            return "huge", "IPv6 /" + str(net.prefixlen)
        if not private and net.prefixlen < 32:
            return "large", "public IPv6 /" + str(net.prefixlen)
    return "ok", ("private" if private else "narrow public") + " /" + str(net.prefixlen)

def split_tokens(value: str) -> List[str]:
    return [t for t in re.split(r"[\s,]+", value or "") if t]

def exim_list(value: str) -> List[str]:
    """Split an Exim list honouring '<sep' and doubled-colon escaping."""
    v = (value or "").strip()
    if not v:
        return []
    sep = ":"
    m = re.match(r"^<\s*(\S)\s*", v)
    if m:
        sep = m.group(1)
        v = v[m.end():]
    if sep == ":":
        v = v.replace("::", "\x00")
        items = [p.replace("\x00", ":") for p in v.split(":")]
    else:
        items = v.split(sep)
    return [i.strip() for i in items if i.strip()]

_WEAK_CIPHER_TOKENS = ["NULL", "EXPORT", "EXP", "RC4", "DES", "3DES", "MD5", "LOW", "ADH", "AECDH",
                       "aNULL", "eNULL", "SSLv2", "SSLv3", "IDEA", "SEED", "RC2", "PSK"]

def weak_cipher_terms(spec: str) -> List[str]:
    """Return weak cipher families explicitly *enabled* in an OpenSSL/GnuTLS string."""
    found: List[str] = []
    for tok in re.split(r"[:\s,]+", spec or ""):
        if not tok or tok.startswith("!") or tok.startswith("-"):
            continue
        clean = tok.lstrip("+@")
        for part in clean.split("+"):
            for w in _WEAK_CIPHER_TOKENS:
                if part.upper() == w.upper() or re.fullmatch(r"(?i)(EXP|EXPORT|NULL|RC4|DES|MD5)[-_A-Z0-9]*", part):
                    if part not in found:
                        found.append(part)
                    break
    gnutls = re.findall(r"\+VERS-(SSL3\.0|TLS1\.0|TLS1\.1)", spec or "", re.I)
    found += ["+VERS-" + g for g in gnutls]
    return found
