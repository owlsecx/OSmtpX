from __future__ import annotations

from typing import Dict, List, Optional

from .colours import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 45, "high": 25, "medium": 12, "low": 5, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

_SARIF_SCORE: Dict[str, str] = {
    "critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.5", "pass": "0.0",
}

# MTA key → display name
MTAS: Dict[str, str] = {
    "postfix":     "Postfix",
    "exim":        "Exim",
    "debian-exim": "Exim (Debian dc_*)",
    "opensmtpd":   "OpenSMTPD",
    "sendmail":    "Sendmail",
    "filesystem":  "Filesystem / Secrets",
}

# Category key → display name
CATEGORIES: Dict[str, str] = {
    "relay":      "Open Relay / Relay Control",
    "enum":       "Address Enumeration (VRFY/EXPN)",
    "tls":        "Transport Encryption",
    "auth":       "SMTP AUTH / Credentials",
    "policy":     "HELO / Sender Policy",
    "resilience": "Queue / Resource Limits",
    "disclosure": "Information Disclosure",
    "perms":      "File Permissions / Secrets",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def norm_sev(s: Optional[str], default: str = "info") -> str:
    s = (s or "").strip().lower()
    aliases = {"crit": "critical", "hi": "high", "med": "medium", "moderate": "medium",
               "warn": "medium", "warning": "medium", "lo": "low", "informational": "info",
               "none": "pass", "note": "info"}
    s = aliases.get(s, s)
    return s if s in _SEV_RANK else default
