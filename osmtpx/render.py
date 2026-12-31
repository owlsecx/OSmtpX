from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, Optional

from .colours import C, color
from .config import CONFIG
from .findings import MTAS, SEVERITIES, _SEV_COLOR, sev_label
from .scoring import _GRADE_COLOR, filter_findings
from .ui import ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# CONSOLE RENDERING
# ═══════════════════════════════════════════════════════════════

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_targets(report: Dict[str, Any]) -> None:
    section("Configuration files")
    if not report["targets"]:
        print("  │ " + color("(none found)", C.DIM))
        return
    rows = [[t["kind"], t["path"], str(t["lines"])] for t in report["targets"]]
    table(["Type", "Path", "Lines"], rows, max_col=60)

def render_finding(f: Dict[str, Any], verbose: bool = True) -> None:
    loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
    print("  " + sev_label(f["severity"]) + " " + color(f["rule"], C.MAGENTA + C.BOLD) + "  "
          + color(f["title"], C.WHITE + C.BOLD))
    print("      " + color("at  ", C.DIM) + color(loc, C.CYAN))
    if f["evidence"]:
        print("      " + color("cfg ", C.DIM) + color(f["evidence"][:150], C.YELLOW))
    if verbose:
        wrap_print(f["detail"], indent=6)
        print("      " + color("fix ", C.DIM) + color("", C.GREEN))
        wrap_print(f["fix"], indent=8, clr=C.GREEN)
        refs = f["cwe"] + ("  │  ATT&CK " + f["mitre"] if f["mitre"] else "")
        print("      " + color(refs, C.BLUE))
    print()

def render_summary(report: Dict[str, Any], min_sev: str = "info") -> None:
    section("Summary")
    c = report["counts"]
    parts = []
    for s in SEVERITIES[:-1]:
        parts.append(color(s.upper() + " " + str(c.get(s, 0)), _SEV_COLOR[s]))
    print("  │ " + "  ".join(parts))
    print("  │ Score " + score_bar(report["score"]) + " " + str(report["score"]) + "/100   Grade "
          + grade_color(report["grade"]))
    if report["by_mta"]:
        print("  │ By component: " + ", ".join(MTAS.get(k, k) + "=" + str(v)
                                             for k, v in sorted(report["by_mta"].items())))
    if min_sev != "info":
        print("  │ " + color("Showing severity ≥ " + min_sev, C.DIM))

def render_report(report: Dict[str, Any], min_sev: str = "info", verbose: bool = True,
                  show_pass: Optional[bool] = None) -> None:
    if show_pass is None:
        show_pass = bool(CONFIG.get("show_pass", True))
    print_header("OSmtpX Audit Report" + ("  —  root " + report["root"] if report["root"] else ""))
    render_targets(report)
    shown = filter_findings(report, min_sev)
    section("Findings (" + str(len(shown)) + ")")
    print()
    if not shown:
        ok("No findings at or above '" + min_sev + "'.")
    for f in shown:
        render_finding(f, verbose)
    if show_pass and report["passed"]:
        section("Passed checks")
        for p in report["passed"]:
            print("  │ " + color("[✔]", C.GREEN) + " " + color(MTAS.get(p["mta"], p["mta"]), C.DIM)
                  + "  " + p["check"])
    if report["notes"]:
        section("Notes")
        for n in report["notes"]:
            print("  │ " + color("·", C.DIM) + " " + color(n, C.DIM))
    render_summary(report, min_sev)
    print(accepted_text(report), end="")

def render_compact(report: Dict[str, Any], min_sev: str = "info") -> None:
    shown = filter_findings(report, min_sev)
    rows = []
    for f in shown:
        loc = f["file"].split("/")[-1] + (":" + str(f["line"]) if f["line"] else "")
        rows.append([sev_label(f["severity"]), f["rule"], f["title"], loc])
    if rows:
        table(["Severity", "Rule", "Title", "Location"], rows, max_col=58)
    else:
        ok("No findings at or above '" + min_sev + "'.")
    render_summary(report, min_sev)
