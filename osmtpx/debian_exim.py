from __future__ import annotations

import re
from typing import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# DEBIAN update-exim4.conf.conf PARSER
# ═══════════════════════════════════════════════════════════════

def parse_debian_exim(text: str) -> Dict[str, Tuple[str, int]]:
    out: Dict[str, Tuple[str, int]] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not st or st.startswith("#"):
            continue
        m = re.match(r"^(dc_[a-z0-9_]+|CFILEMODE)\s*=\s*(.*)$", st)
        if m:
            v = m.group(2).strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[m.group(1)] = (v, i)
    return out

def debian_to_macros(dc: Dict[str, Tuple[str, int]]) -> Dict[str, str]:
    """Approximate how update-exim4.conf maps dc_* onto template macros."""
    g = lambda k: dc.get(k, ("", 0))[0]
    return {
        "MAIN_RELAY_NETS":         g("dc_relay_nets"),
        "MAIN_RELAY_TO_DOMAINS":   g("dc_relay_domains"),
        "MAIN_LOCAL_INTERFACES":   g("dc_local_interfaces"),
        "DCsmarthost":             g("dc_smarthost"),
    }
