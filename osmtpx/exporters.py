from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
import re
import textwrap
from typing import Any, Dict, List

from .findings import CATEGORIES, MTAS, SEVERITIES, _SARIF_LEVEL, _SARIF_SCORE
from .identity import __version__, __website__
from .rules import RULES
from .scoring import filter_findings, filtered_report

# ═══════════════════════════════════════════════════════════════
# EXPORTERS
# ═══════════════════════════════════════════════════════════════

def report_to_txt(report: Dict[str, Any], min_sev: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    w("OSmtpX " + __version__ + " — Offline SMTP/MTA Configuration Audit\n")
    w("=" * 70 + "\n")
    w("Generated : " + report["generated"] + "\n")
    if report["root"]:
        w("Root      : " + report["root"] + "\n")
    w("Score     : " + str(report["score"]) + "/100  (grade " + report["grade"] + ")\n")
    w("Counts    : " + ", ".join(s + "=" + str(report["counts"].get(s, 0)) for s in SEVERITIES[:-1]) + "\n")
    w("Min sev   : " + min_sev + "\n\n")
    w("Files audited\n" + "-" * 70 + "\n")
    for t in report["targets"]:
        w("  [" + t["kind"] + "] " + t["path"] + " (" + str(t["lines"]) + " lines)\n")
    w("\nFindings\n" + "-" * 70 + "\n")
    shown = filter_findings(report, min_sev)
    if not shown:
        w("  none\n")
    for f in shown:
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        w("\n[" + f["severity"].upper() + "] " + f["rule"] + " — " + f["title"] + "\n")
        w("  Location : " + loc + "\n")
        if f["evidence"]:
            w("  Evidence : " + f["evidence"] + "\n")
        w("  CWE      : " + f["cwe"] + "\n")
        if f["mitre"]:
            w("  ATT&CK   : " + f["mitre"] + "\n")
        for ln in textwrap.wrap("Detail   : " + f["detail"], 96, subsequent_indent="             "):
            w("  " + ln + "\n")
        for ln in textwrap.wrap("Fix      : " + f["fix"], 96, subsequent_indent="             "):
            w("  " + ln + "\n")
    if report["passed"]:
        w("\nPassed checks\n" + "-" * 70 + "\n")
        for p in report["passed"]:
            w("  [OK] " + MTAS.get(p["mta"], p["mta"]) + ": " + p["check"] + "\n")
    if report["notes"]:
        w("\nNotes\n" + "-" * 70 + "\n")
        for n in report["notes"]:
            w("  - " + n + "\n")
    w("\n" + __website__ + "\n")
    return out.getvalue() + accepted_text(report)

def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")

def report_to_md(report: Dict[str, Any], min_sev: str = "info") -> str:
    L: List[str] = []
    L.append("# OSmtpX — MTA Configuration Audit")
    L.append("")
    L.append("- **Generated:** " + report["generated"])
    if report["root"]:
        L.append("- **Root:** `" + report["root"] + "`")
    L.append("- **Score:** " + str(report["score"]) + "/100 — grade **" + report["grade"] + "**")
    L.append("- **Minimum severity shown:** " + min_sev)
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---:|")
    for s in SEVERITIES[:-1]:
        L.append("| " + s + " | " + str(report["counts"].get(s, 0)) + " |")
    L.append("")
    L.append("## Files")
    L.append("")
    for t in report["targets"]:
        L.append("- `" + t["path"] + "` (" + t["kind"] + ", " + str(t["lines"]) + " lines)")
    L.append("")
    shown = filter_findings(report, min_sev)
    L.append("## Findings (" + str(len(shown)) + ")")
    L.append("")
    if shown:
        L.append("| Sev | Rule | Title | Location | CWE | ATT&CK |")
        L.append("|---|---|---|---|---|---|")
        for f in shown:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + " | ".join(_md_escape(x) for x in
                                       (f["severity"], f["rule"], f["title"], "`" + loc + "`",
                                        f["cwe"], f["mitre"])) + " |")
        L.append("")
        for f in shown:
            L.append("### " + f["rule"] + " — " + f["title"])
            L.append("")
            L.append("*Severity:* **" + f["severity"] + "** · *Category:* " + CATEGORIES.get(f["category"], f["category"]))
            L.append("")
            if f["evidence"]:
                L.append("```")
                L.append(f["evidence"])
                L.append("```")
                L.append("")
            L.append(f["detail"])
            L.append("")
            L.append("**Remediation:** " + f["fix"])
            L.append("")
    else:
        L.append("_No findings._")
        L.append("")
    if report["passed"]:
        L.append("## Passed checks")
        L.append("")
        for p in report["passed"]:
            L.append("- ✔ " + MTAS.get(p["mta"], p["mta"]) + ": " + p["check"])
        L.append("")
    if report["notes"]:
        L.append("## Notes")
        L.append("")
        for n in report["notes"]:
            L.append("- " + n)
        L.append("")
    L.append("---")
    L.append("_OSmtpX " + __version__ + " · " + __website__ + "_")
    return "\n".join(L) + "\n" + accepted_text(report, "md")

def report_to_json(report: Dict[str, Any], min_sev: str = "info") -> str:
    return json.dumps(filtered_report(report, min_sev), indent=2, ensure_ascii=False)

def report_to_csv(report: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "rule", "title", "mta", "category", "file", "line", "evidence",
                 "cwe", "mitre", "fix"])
    for f in filter_findings(report, min_sev):
        wr.writerow([f["severity"], f["rule"], f["title"], f["mta"], f["category"], f["file"],
                     f["line"], f["evidence"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(report: Dict[str, Any], min_sev: str = "info") -> str:
    shown = filter_findings(report, min_sev)
    used = sorted({f["rule"] for f in shown})
    rule_index = {rid: i for i, rid in enumerate(used)}
    rules = []
    for rid in used:
        r = RULES[rid]
        tags = ["security", "smtp", r["mta"], r["category"], r["cwe"]]
        tags += ["attack:" + x.strip() for x in r["mitre"].split(";") if x.strip()]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["fix"], "markdown": "**Remediation:** " + r["fix"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r["severity"], "note")},
            "properties": {"tags": tags, "security-severity": _SARIF_SCORE.get(r["severity"], "0.0"),
                           "cwe": r["cwe"], "mitre": r["mitre"]},
        })
    results = []
    for f in shown:
        uri = f["file"].lstrip("/") if f["file"] else "unknown"
        region: Dict[str, Any] = {"startLine": max(1, int(f["line"] or 1))}
        if f["evidence"]:
            region["snippet"] = {"text": f["evidence"]}
        results.append({
            "ruleId": f["rule"], "ruleIndex": rule_index[f["rule"]],
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "ROOT"},
                                                "region": region}}],
            "properties": {"severity": f["severity"], "security-severity": _SARIF_SCORE.get(f["severity"]),
                           "cwe": f["cwe"], "mitre": f["mitre"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OSmtpX", "version": __version__,
                                "semanticVersion": __version__,
                                "informationUri": "https://" + __website__, "rules": rules}},
            "originalUriBaseIds": {"ROOT": {"uri": "file://" + (report["root"].rstrip("/") + "/"
                                                               if report["root"] else "/")}},
            "results": results,
            "properties": {"score": report["score"], "grade": report["grade"]},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)

EXPORTERS = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
