from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# SENDMAIL PARSER (.mc / .cf excerpts)
# ═══════════════════════════════════════════════════════════════

_M4_TO_OPTION: Dict[str, str] = {
    "confPRIVACY_FLAGS":      "PrivacyOptions",
    "confAUTH_OPTIONS":       "AuthOptions",
    "confAUTH_MECHANISMS":    "AuthMechanisms",
    "confSMTP_LOGIN_MSG":     "SmtpGreetingMessage",
    "confSERVER_SSL_OPTIONS": "ServerSSLOptions",
    "confCLIENT_SSL_OPTIONS": "ClientSSLOptions",
    "confCIPHER_LIST":        "CipherList",
    "confSERVER_CERT":        "ServerCertFile",
    "confSERVER_KEY":         "ServerKeyFile",
    "confCLIENT_KEY":         "ClientKeyFile",
    "confMAX_MESSAGE_SIZE":   "MaxMessageSize",
    "confMAX_RCPTS_PER_MESSAGE": "MaxRecipientsPerMessage",
}

def parse_sendmail(text: str) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {"format": "cf", "features": [], "options": {}, "trust_auth": None,
                           "daemons": [], "access_entries": []}
    if re.search(r"\b(FEATURE|define|OSTYPE|MAILER|DOMAIN)\s*\(", text):
        cfg["format"] = "mc"
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if cfg["format"] == "mc":
            if line.startswith("dnl"):
                continue
            line = re.sub(r"\bdnl\b.*$", "", line).strip()
            for m in re.finditer(r"FEATURE\(\s*`?([\w.-]+)'?\s*(?:,\s*`?([^')]*)'?)?\s*\)", line):
                cfg["features"].append((m.group(1), (m.group(2) or "").strip(), i))
            m = re.search(r"define\(\s*`?(\w+)'?\s*,\s*`([^']*)'", line) or \
                re.search(r"define\(\s*`?(\w+)'?\s*,\s*([^)]*)\)", line)
            if m:
                name = _M4_TO_OPTION.get(m.group(1), m.group(1))
                cfg["options"][name] = (m.group(2).strip(), i)
            m = re.search(r"TRUST_AUTH_MECH\(\s*`([^']*)'", line)
            if m:
                cfg["trust_auth"] = (m.group(1).strip(), i)
            m = re.search(r"DAEMON_OPTIONS\(\s*`([^']*)'", line)
            if m:
                cfg["daemons"].append((m.group(1), i))
        else:
            m = re.match(r"^O\s*([A-Za-z]+)\s*=\s*(.*)$", line)
            if m:
                cfg["options"][m.group(1)] = (m.group(2).strip(), i)
                continue
            m = re.match(r"^C\{TrustAuthMech\}\s*(.*)$", line)
            if m:
                cfg["trust_auth"] = (m.group(1).strip(), i)
            m = re.match(r"^O\s+DaemonPortOptions\s*=\s*(.*)$", line)
            if m:
                cfg["daemons"].append((m.group(1), i))
    return cfg

def parse_access_map(text: str) -> List[Tuple[str, str, int]]:
    out: List[Tuple[str, str, int]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not st or st.startswith("#"):
            continue
        parts = st.split(None, 1)
        if len(parts) == 2:
            out.append((parts[0], parts[1].strip(), i))
    return out
