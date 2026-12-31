from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT & FINDINGS
# ═══════════════════════════════════════════════════════════════

class Target:
    """One configuration file (or virtual concatenation) to audit."""

    def __init__(self, kind: str, display: str, text: str,
                 real: Optional[Path] = None, parts: Optional[List[Path]] = None) -> None:
        self.kind    = kind          # postfix-main | postfix-master | exim | debian-exim | opensmtpd | sendmail
        self.display = display
        self.text    = text
        self.real    = real
        self.parts   = parts or ([real] if real else [])
        self.parsed: Any = None

    def as_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "path": self.display,
                "lines": self.text.count("\n") + (1 if self.text and not self.text.endswith("\n") else 0)}

class AuditContext:
    def __init__(self, root: Optional[Path] = None) -> None:
        self.root: Optional[Path] = root
        self.targets: List[Target] = []
        self.findings: List[Dict[str, Any]] = []
        self.passed: List[Dict[str, str]] = []
        self.notes: List[str] = []
        # absolute path (as written in config) → (kind, referenced-by)
        self.refs: Dict[str, Tuple[str, str]] = {}
        self._seen: set = set()

    # ── findings ──
    def add(self, rid: str, target: Optional[Target], line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None, path: Optional[str] = None) -> None:
        rule = RULES.get(rid)
        if not rule:
            return
        sev = severity or rule["severity"]
        fpath = path if path is not None else (target.display if target else "")
        key = (rid, fpath, line, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "rule": rid, "severity": sev, "title": rule["title"], "mta": rule["mta"],
            "category": rule["category"], "file": fpath, "line": int(line or 0),
            "evidence": evidence.strip()[:300], "detail": detail or rule["description"],
            "fix": rule["fix"], "cwe": rule["cwe"], "mitre": rule["mitre"],
        })

    def ok(self, mta: str, text: str, path: str = "") -> None:
        self.passed.append({"mta": mta, "check": text, "file": path})

    def ref(self, path: str, kind: str, by: str) -> None:
        path = (path or "").strip().strip("\"'")
        if not path or not path.startswith("/"):
            return
        if path not in self.refs:
            self.refs[path] = (kind, by)

    def resolve(self, path: str) -> Optional[Path]:
        """Map an absolute path from a config onto the audit root (read-only)."""
        if self.root is None:
            return None
        return self.root / path.lstrip("/")

def map_path(spec: str) -> str:
    """Postfix/Exim style 'type:/path' → '/path' (empty if not a file table)."""
    spec = spec.strip().strip(",").strip("\"'")
    if not spec:
        return ""
    if ":" in spec:
        typ, _, rest = spec.partition(":")
        if typ.lower() in ("hash", "btree", "lmdb", "cdb", "dbm", "sdbm", "texthash", "regexp",
                           "pcre", "cidr", "file", "lsearch", "dbz", "inline", "static",
                           "proxy", "unionmap", "pipemap", "mysql", "pgsql", "ldap", "sqlite",
                           "memcache", "tcp", "socketmap", "nis", "nisplus", "netinfo", "fail"):
            if typ.lower() == "proxy":
                return map_path(rest)
            return rest if rest.startswith("/") else ""
    return spec if spec.startswith("/") else ""
