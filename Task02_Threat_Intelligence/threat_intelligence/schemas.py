
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field, ConfigDict


def utc_now():
    return datetime.now(timezone.utc)


class ThreatCategory(str, Enum):
    MALICIOUS_PROCESS = "malicious_process"
    UNAUTHORIZED_EXECUTION = "unauthorized_execution"
    MALICIOUS_IP = "malicious_ip"
    MALICIOUS_DOMAIN = "malicious_domain"
    PROTECTED_RESOURCE_MODIFICATION = (
        "protected_resource_modification"
    )


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"
    PROCESS_NAME = "process_name"
    PATH = "path"


class DetectionModule(str, Enum):
    PROCESS = "process"
    NETWORK = "network"
    PERSISTENCE = "persistence"


class ValidityStatus(str, Enum):
    PENDING = "pending"
    VALID = "valid"
    INVALID = "invalid"
    EXPIRED = "expired"


class IOC(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True
    )

    id: str = Field(
        default_factory=lambda: f"IOC-{uuid4().hex}"
    )

    type: IOCType

    category: ThreatCategory

    value: str = Field(min_length=1)

    source: str = Field(min_length=1)

    confidence: float = Field(
        ge=0.0,
        le=1.0
    )

    version: int = Field(
        default=1,
        ge=1
    )

    enabled: bool = False

    validity_status: ValidityStatus = (
        ValidityStatus.PENDING
    )

    created_at: datetime = Field(
        default_factory=utc_now
    )

    updated_at: datetime = Field(
        default_factory=utc_now
    )

    expires_at: datetime | None = None



from typing import Any, Literal


class Severity(str, Enum):

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Detection(BaseModel):

    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1)

    conditions: dict[str, Any] = Field(
        min_length=1
    )


class Response(BaseModel):

    model_config = ConfigDict(extra="forbid")

    action: Literal["investigate"]


class ADISRule(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True
    )

    rule_id: str = Field(min_length=1)

    rule_name: str = Field(min_length=1)

    threat_category: str = Field(min_length=1)

    description: str

    severity: Severity

    enabled: bool = False

    detection: Detection

    response: Response


class ManagedRule(BaseModel):

    model_config = ConfigDict(extra="forbid")

    rule: ADISRule

    module: DetectionModule

    source: str = Field(min_length=1)

    confidence: float = Field(
        ge=0.0,
        le=1.0
    )

    version: int = Field(default=1, ge=1)

    validity_status: ValidityStatus = (
        ValidityStatus.PENDING
    )

    created_at: datetime = Field(
        default_factory=utc_now
    )

    updated_at: datetime = Field(
        default_factory=utc_now
    )

    expires_at: datetime | None = None

    def export_rule(self):

        if self.validity_status != ValidityStatus.VALID:
            raise ValueError("Rule is not validated")

        if not self.rule.enabled:
            raise ValueError("Rule is disabled")

        if self.expires_at is not None:
            if self.expires_at.utcoffset() is None:
                raise ValueError(
                    "Expiration must include timezone"
                )

            if self.expires_at <= utc_now():
                raise ValueError("Rule is expired")

        return self.rule.model_dump(mode="json")





from pydantic import AwareDatetime


class IOCCreate(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True
    )

    type: IOCType

    category: ThreatCategory

    value: str = Field(min_length=1)

    source: str = Field(min_length=1)

    confidence: float = Field(
        strict=True,
        ge=0,
        le=1
    )

    expires_at: AwareDatetime | None = None

    def to_ioc(self) -> IOC:

        return IOC(**self.model_dump())


class RuleCreate(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True
    )

    rule: ADISRule

    module: DetectionModule

    source: str = Field(min_length=1)

    confidence: float = Field(
        strict=True,
        ge=0,
        le=1
    )

    expires_at: AwareDatetime | None = None

    def to_managed_rule(self) -> ManagedRule:

        data = self.model_dump(
            exclude={"rule"}
        )

        safe_rule = self.rule.model_copy(
            deep=True,
            update={"enabled": False}
        )

        return ManagedRule(
            rule=safe_rule,
            **data
        )
