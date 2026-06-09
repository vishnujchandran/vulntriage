from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from .models import Finding

SEVERITY_ORDER = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "unknown": 0,
}


def normalize_severity(raw: Optional[str]) -> str:
    if not raw:
        return "unknown"
    val = str(raw).strip().lower()
    aliases = {
        "med": "medium",
        "moderate": "medium",
        "informational": "info",
    }
    return aliases.get(val, val if val in SEVERITY_ORDER else "unknown")


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(sev, 0)


def safe_read_jsonl(path: Path) -> Iterable[Dict[str, Any]]:
    if not path.exists():
        return []

    items: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    items.append(item)
            except json.JSONDecodeError:
                print(f"[warn] {path}:{n} invalid JSON line skipped")
    return items


def host_key(target: str) -> str:
    parsed = urlparse(target)
    if parsed.hostname:
        return parsed.hostname.lower()
    return target.split(":")[0].strip().lower().strip("/")


def remediation_for_severity(sev: str) -> str:
    if sev in ("critical", "high"):
        return "Validate impact, apply fix immediately, and add regression checks."
    if sev == "medium":
        return "Address in current sprint and verify with re-test."
    if sev == "low":
        return "Fix in hardening backlog and confirm in next security test cycle."
    if sev == "info":
        return "Document context and monitor for abuse paths."
    return "Review manually and define remediation based on verified impact."


def parse_nuclei(path: Path) -> List[Finding]:
    findings: List[Finding] = []
    for r in safe_read_jsonl(path):
        info = r.get("info") or {}
        target = (
            r.get("matched-at")
            or r.get("host")
            or r.get("url")
            or r.get("ip")
            or "unknown-target"
        )
        issue = info.get("name") or r.get("template-id") or "Unnamed nuclei finding"
        severity = normalize_severity(info.get("severity"))
        template_id = str(r.get("template-id") or "nuclei-unknown")

        evidence_parts = []
        if r.get("matcher-name"):
            evidence_parts.append(f"matcher={r['matcher-name']}")
        if r.get("matched-at"):
            evidence_parts.append(f"matched={r['matched-at']}")
        extracted = r.get("extracted-results")
        if isinstance(extracted, list) and extracted:
            evidence_parts.append(f"extract={extracted[0]}")
        if r.get("curl-command"):
            evidence_parts.append("curl-command available")
        evidence = " | ".join(evidence_parts) if evidence_parts else "Template matched; verify manually."

        confidence = "high" if r.get("matcher-name") or extracted else "medium"
        remediation = info.get("remediation") or remediation_for_severity(severity)

        findings.append(
            Finding(
                target=str(target),
                issue=str(issue),
                severity=severity,
                confidence=confidence,
                source="nuclei",
                template_id=template_id,
                evidence=evidence,
                remediation=str(remediation),
                metadata={
                    "tags": info.get("tags", []),
                    "reference": info.get("reference", []),
                    "cve": info.get("classification", {}).get("cve-id", []),
                },
            )
        )
    return findings


def parse_generic(path: Path) -> List[Finding]:
    findings: List[Finding] = []
    required = {
        "target",
        "issue",
        "severity",
        "confidence",
        "source",
        "template_id",
        "evidence",
        "remediation",
    }
    for r in safe_read_jsonl(path):
        if not required.issubset(r.keys()):
            print(f"[warn] {path} contains non-normalized line; skipped")
            continue
        findings.append(
            Finding(
                target=str(r["target"]),
                issue=str(r["issue"]),
                severity=normalize_severity(str(r["severity"])),
                confidence=str(r["confidence"]),
                source=str(r["source"]),
                template_id=str(r["template_id"]),
                evidence=str(r["evidence"]),
                remediation=str(r["remediation"]),
                metadata=r.get("metadata", {}) if isinstance(r.get("metadata"), dict) else {},
            )
        )
    return findings


def load_httpx_index(path: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    if not path:
        return {}
    index: Dict[str, Dict[str, Any]] = {}
    for r in safe_read_jsonl(path):
        target = r.get("url") or r.get("input") or r.get("host")
        if not target:
            continue
        key = host_key(str(target))
        index[key] = {
            "status_code": r.get("status_code"),
            "title": r.get("title"),
            "webserver": r.get("webserver"),
            "tech": r.get("tech", []),
        }
    return index


def enrich_with_httpx(findings: List[Finding], httpx_index: Dict[str, Dict[str, Any]]) -> None:
    for f in findings:
        key = host_key(f.target)
        host_data = httpx_index.get(key)
        if not host_data:
            continue
        f.metadata = {**f.metadata, "httpx": host_data}


def deduplicate(findings: List[Finding]) -> List[Finding]:
    seen: set[Tuple[str, str, str]] = set()
    out: List[Finding] = []
    for f in findings:
        key = (
            f.target.strip().lower(),
            (f.template_id or f.issue).strip().lower(),
            f.evidence.strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -severity_rank(f.severity),
            f.target.lower(),
            f.issue.lower(),
        ),
    )


def write_json(path: Path, findings: List[Finding]) -> None:
    path.write_text(
        json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def write_markdown(path: Path, findings: List[Finding]) -> None:
    counts = Counter(f.severity for f in findings)
    lines = [
        "# vulntriage findings report",
        "",
        "**Legal scope:** Authorized targets only (owned assets, labs/CTFs, or explicit written permission).",
        "",
        "## Severity summary",
        "",
        f"- Critical: {counts.get('critical', 0)}",
        f"- High: {counts.get('high', 0)}",
        f"- Medium: {counts.get('medium', 0)}",
        f"- Low: {counts.get('low', 0)}",
        f"- Info: {counts.get('info', 0)}",
        f"- Unknown: {counts.get('unknown', 0)}",
        "",
        "## Prioritized findings",
        "",
        "| Severity | Target | Issue | Evidence | Remediation |",
        "|---|---|---|---|---|",
    ]

    for f in findings:
        evidence = f.evidence.replace("|", "\\|")
        rem = f.remediation.replace("|", "\\|")
        target = f.target.replace("|", "\\|")
        issue = f.issue.replace("|", "\\|")
        lines.append(f"| {f.severity} | {target} | {issue} | {evidence} | {rem} |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
