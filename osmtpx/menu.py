from __future__ import annotations

from .modules import module_compare
import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .modules import module_about, module_demo, module_exim, module_explain, module_full_audit, module_last, module_opensmtpd, module_postfix, module_rules, module_secrets, module_sendmail, module_settings, module_templates
from .ui import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "discover & audit every MTA under a root"),
    ("2",  C.CYAN,    "Postfix",             "main.cf + master.cf"),
    ("3",  C.CYAN,    "Exim",                "exim.conf / exim4.conf / dc_* file"),
    ("4",  C.CYAN,    "OpenSMTPD",           "smtpd.conf listeners, pki, match rules"),
    ("5",  C.CYAN,    "Sendmail",            "sendmail.mc / .cf excerpt + access map"),
    ("6",  C.CYAN,    "Secrets & Perms",     "sasl_passwd, sasldb2, secrets, TLS keys"),
    ("7",  C.MAGENTA, "Rule Catalogue",      "all rules with CWE mapping"),
    ("8",  C.MAGENTA, "Explain Rule",        "description, ATT&CK, remediation"),
    ("9",  C.MAGENTA, "Hardened Templates",  "reference configs per MTA"),
    ("10", C.BLUE,    "Last Report",         "compact view & export (TXT/MD/JSON/CSV/SARIF)"),
    ("11", C.BLUE,    "Self-Test Demo",      "weak vs hardened lab, verify detections"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, fail-on, perms ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full_audit,
    "2":  module_postfix,
    "3":  module_exim,
    "4":  module_opensmtpd,
    "5":  module_sendmail,
    "6":  module_secrets,
    "7":  module_rules,
    "8":  module_explain,
    "9":  module_templates,
    "10": module_last,
    "11": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
