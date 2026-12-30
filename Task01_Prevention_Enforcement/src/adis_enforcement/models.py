"""Common data models: the Finding input and the EnforcementResult output.

These two shapes are the integration contract with other ADIS modules
(detection modules produce Findings; Task 04 consumes EnforcementResults).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class FindingStatus(str, Enum):
    CONFIRMED = "confirmed"      # known-threat match, eligible for enforcement
    SUSPICIOUS = "suspicious"    # needs investigation, NEVER enforced


class Category(str, Enum):
    MALICIOUS_PROCESS = "malicious_process"
    UNAUTHORIZED_EXECUTION = "unauthorized_execution"
    MALICIOUS_IP = "malicious_ip"
    MALICIOUS_DOMAIN = "malicious_domain"
    PROTECTED_RESOURCE_MODIFICATION = "protected_resource_modification"


class Action(str, Enum):
    TERMINATE_PROCESS = "terminate_process"
    BLOCK_EXECUTION = "block_execution"
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    PROTECT_FILE = "protect_file"
    NONE = "none"


class Outcome(str, Enum):
    EXECUTED = "executed"
    FAILED = "failed"
    REJECTED = "rejected"
    SKIPPED_SUSPICIOUS = "skipped_suspicious"
    DRY_RUN = "dry_run"
    ALREADY_APPLIED = "already_applied"


class FindingError(ValueError):
    pass


@dataclass
class Finding:
    finding_id: str
    module: str
    category: str
    status: str
    confidence: float
    target: Dict[str, Any]
    timestamp: str = field(default_factory=utcnow)
    evidence: List[Any] = field(default_factory=list)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Finding":
        if not isinstance(d, dict):
            raise FindingError("finding must be an object")
        required = ["finding_id", "module", "category", "status", "confidence", "target"]
        missing = [k for k in required if k not in d]
        if missing:
            raise FindingError(f"missing fields: {', '.join(missing)}")
        if not isinstance(d["target"], dict):
            raise FindingError("target must be an object")
        try:
            Category(d["category"])
        except ValueError:
            raise FindingError(f"unknown category: {d['category']!r}")
        try:
            FindingStatus(d["status"])
        except ValueError:
            raise FindingError(f"unknown status: {d['status']!r}")
        try:
            conf = float(d["confidence"])
        except (TypeError, ValueError):
            raise FindingError("confidence must be a number")
        if not 0.0 <= conf <= 1.0:
            raise FindingError("confidence must be between 0 and 1")
        if not str(d["finding_id"]).strip():
            raise FindingError("finding_id must not be empty")
        return Finding(
            finding_id=str(d["finding_id"]), module=str(d["module"]),
            category=d["category"], status=d["status"], confidence=conf,
            target=d["target"], timestamp=d.get("timestamp") or utcnow(),
            evidence=list(d.get("evidence", [])),
        )


@dataclass
class EnforcementResult:
    finding_id: str
    action: str
    outcome: str
    message: str
    target: Dict[str, Any] = field(default_factory=dict)
    details: Dict[str, Any] = field(default_factory=dict)   # state Task 04 needs to verify/undo
    timestamp: str = field(default_factory=utcnow)
    enforcement_id: str = field(default_factory=lambda: "ENF-" + uuid.uuid4().hex[:12])
    policy_version: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
