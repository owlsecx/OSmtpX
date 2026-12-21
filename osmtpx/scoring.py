from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .colours import C
from .context import AuditContext
from .findings import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .identity import __version__
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & REPORT MODEL
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = 0
    seen_rules: Dict[str, int] = {}
    for f in findings:
        n = seen_rules.get(f["rule"], 0)
        seen_rules[f["rule"]] = n + 1
        base = _SEV_PENALTY.get(f["severity"], 0)
        penalty += base if n == 0 else base // 3      # repeated rule hits weigh less
    score = max(0, 100 - penalty)
    grade = _letter(score)
    crit = sum(1 for f in findings if f["severity"] == "critical")
    if crit and grade in ("A+", "A", "B", "C", "D"):
        grade = "E"
    return score, grade

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["file"], f["line"], f["rule"]))

def build_report(ctx: AuditContext, elapsed: float) -> Dict[str, Any]:
    findings = sort_findings(ctx.findings)
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score, grade = compute_score(findings)
    by_mta: Dict[str, int] = {}
    for f in findings:
        by_mta[f["mta"]] = by_mta.get(f["mta"], 0) + 1
    return {
        "tool": "OSmtpX", "version": __version__, "generated": stamp(utc=True) + " UTC",
        "root": str(ctx.root) if ctx.root else "", "elapsed": round(elapsed, 3),
        "targets": [t.as_dict() for t in ctx.targets],
        "findings": findings, "passed": ctx.passed, "notes": ctx.notes,
        "counts": counts, "by_mta": by_mta, "score": score, "grade": grade,
    }

def filter_findings(report: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in report["findings"] if sev_at_least(f["severity"], min_sev)]

def filtered_report(report: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    r = dict(report)
    r["findings"] = filter_findings(report, min_sev)
    r["min_severity"] = min_sev
    return r

def worst_severity(findings: List[Dict[str, Any]]) -> str:
    worst = "pass"
    for f in findings:
        if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(worst, 0):
            worst = f["severity"]
    return worst
