# OSmtpX — Offline SMTP / MTA Config Auditor
# Read-only, offline auditor for mail transfer agent configuration: Postfix
# (main.cf/master.cf), Exim (incl. Debian update-exim4.conf.conf), OpenSMTPD
# and Sendmail. Detects open relay, VRFY/EXPN, STARTTLS/cipher weakness,
# plaintext AUTH, HELO/sender policy and world-readable SASL/TLS secrets, with
# 70+ rules mapped to CWE + MITRE ATT&CK, scoring/grade, and TXT/MD/JSON/CSV/
# SARIF export. Nothing is ever sent on the wire.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# Populate the rule catalogue (module-level _r() registrations).
from . import rules  # noqa: E402,F401
