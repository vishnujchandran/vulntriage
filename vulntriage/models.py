from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class Finding:
    target: str
    issue: str
    severity: str
    confidence: str
    source: str
    template_id: str
    evidence: str
    remediation: str
    metadata: Dict[str, Any]
