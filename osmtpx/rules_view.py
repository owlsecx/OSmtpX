from __future__ import annotations

from typing import Optional

from .colours import C, color
from .findings import CATEGORIES, MTAS, _SEV_COLOR, sev_label
from .rules import RULES, _MITRE_NAMES
from .ui import err, info, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE VIEW
# ═══════════════════════════════════════════════════════════════

def rules_text(mta: Optional[str] = None) -> str:
    lines = []
    for rid, r in RULES.items():
        if mta and r["mta"] != mta:
            continue
        lines.append(rid.ljust(6) + " " + r["severity"].ljust(8) + " " + r["mta"].ljust(11) + " "
                     + r["cwe"].ljust(8) + " " + r["mitre"].ljust(18) + " " + r["title"])
    return "\n".join(lines)

def render_rules(mta: Optional[str] = None) -> None:
    rows = []
    for rid, r in RULES.items():
        if mta and r["mta"] != mta:
            continue
        rows.append([color(rid, C.MAGENTA), color(r["severity"], _SEV_COLOR.get(r["severity"], C.WHITE)),
                     r["mta"], r["cwe"], r["title"]])
    table(["Rule", "Severity", "MTA", "CWE", "Title"], rows, max_col=62)
    print()
    info(str(len(rows)) + " rules")

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.upper().strip())
    if not r:
        err("Unknown rule '" + rid + "'.")
        return False
    print_header(r["id"] + " — " + r["title"])
    print("  " + sev_label(r["severity"]) + "  " + color(MTAS.get(r["mta"], r["mta"]), C.CYAN)
          + "  │  " + CATEGORIES.get(r["category"], r["category"]))
    section("Description")
    wrap_print(r["description"], indent=4, clr=C.WHITE)
    section("Remediation")
    wrap_print(r["fix"], indent=4, clr=C.GREEN)
    section("Mappings")
    print("  │ " + color(r["cwe"], C.BLUE) + "  https://cwe.mitre.org/data/definitions/"
          + r["cwe"].split("-")[-1] + ".html")
    for tid in [x.strip() for x in r["mitre"].split(";") if x.strip()]:
        print("  │ " + color(tid, C.BLUE) + "  " + _MITRE_NAMES.get(tid, ""))
    return True
