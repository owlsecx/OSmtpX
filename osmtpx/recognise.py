from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^(?:\w*(?:smtp|lmtp|mailbox|relay|virtual|alias|queue|recipient|sender|header|milter|transport|canonical|daemon_|command_|inet_|local_|default_)\w*|my\w+|compat\w+|biff|append_dot_mydomain|readme_directory|disable_vrfy_command|message_size_limit|tls_\w+|data_directory|mail_\w+)\s*= | ^\S+\s+(?:inet|unix|unix-dgram|fifo|pass)\s+[-yn]\s | ^\s*begin\s+\w+\s*$ | ^\s*(?:primary_hostname|(?:domain|host|address|local_part)list|acl_\w+|auth_advertise_hosts|daemon_\w+|exim_\w+|never_users|log_selector|MAIN_\w+|dc_\w+)\b[^=\n]*= | ^\s*(?:listen\s+on|action\s+\S+|match\s+(?:from|for|auth|tag|mail|!|any)|table\s+\S+|pki\s+\S+\s+\w+|filter\s+\S+\s+(?:phase|proc|chain)|smtp\s+[\w-]+)\s | ^\s*(?:define|undefine|FEATURE|MAILER|OSTYPE|DAEMON_OPTIONS|VERSIONID|include|MASQUERADE_AS|TRUST_AUTH_MECH|INPUT_MAIL_FILTER|LOCAL_DOMAIN|EXPOSED_USER)\s*\( | ^O\s+\w+\s*= | \s(?:RELAY|REJECT|OK|DISCARD|ERROR:\S.*)\s*$""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no mail server setting in it"
