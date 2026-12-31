from __future__ import annotations

from typing import Any, Callable, Dict, List

from .scoring import compute_score

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": str(f.get("file") or ""),
            "line": int(f.get("line") or 0), "target": "", "evidence": str(f.get("evidence") or ""),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""),
            "refs": " / ".join(x for x in (f.get("cwe"), f.get("mitre")) if x and x != "-")}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    score, grade = compute_score(kept)
    return dict(rep, findings=kept, by_mta={m: sum(1 for f in kept if f["mta"] == m) for m in rep["by_mta"]},
                score=score, grade=grade, counts=dict(
        rep["counts"], **{s: sum(1 for f in kept if f["severity"] == s) for s in rep["counts"]}))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": rep.get("root") or "", "score": rep["score"], "grade": rep["grade"],
            "targets": [[t["kind"], t["path"], f"{t['lines']} lines"] for t in rep["targets"]], "notes": (rep.get("notes") or [])}
