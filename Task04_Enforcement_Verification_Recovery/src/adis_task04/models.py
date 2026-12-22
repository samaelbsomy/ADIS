from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict
import uuid

def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

@dataclass
class VerificationResult:
    enforcement_id: str
    finding_id: str
    action: str
    status: str
    message: str
    checked_at: str = field(default_factory=utcnow)
    evidence: Dict[str, Any] = field(default_factory=dict)
    def to_dict(self):
        return asdict(self)

@dataclass
class RecoveryResult:
    recovery_id: str
    enforcement_id: str
    finding_id: str
    action: str
    status: str
    message: str
    recovered_at: str = field(default_factory=utcnow)
    before: Dict[str, Any] = field(default_factory=dict)
    after: Dict[str, Any] = field(default_factory=dict)
    @classmethod
    def create(cls, enforcement, status, message, before=None, after=None):
        def get(key, default=None):
            return enforcement.get(key, default) if isinstance(enforcement, dict) else getattr(enforcement, key, default)
        return cls("REC-" + uuid.uuid4().hex[:12], str(get("enforcement_id", "UNKNOWN")),
                   str(get("finding_id", "UNKNOWN")), str(get("action", "unknown")),
                   status, message, before=before or {}, after=after or {})
    def to_dict(self):
        return asdict(self)
