
from datetime import datetime

from threat_intelligence.schemas import (
    ValidityStatus,
    utc_now
)


def next_state(
    status: ValidityStatus,
    enabled: bool,
    expires_at: datetime | None,
    action: str
) -> tuple[ValidityStatus, bool]:

    # Soft delete / Retire

    if action == "retire":

        return ValidityStatus.INVALID, False

    # Disable

    if action == "disable":

        return status, False

    # Supported operations

    if action not in ("approve", "enable"):

        raise ValueError(
            "Unsupported lifecycle action"
        )

    # Expiration validation

    if expires_at is not None:

        if (
            expires_at.utcoffset() is None
            or expires_at <= utc_now()
        ):

            raise ValueError(
                "Record is expired or has invalid expiration"
            )

    # Approval

    if action == "approve":

        if status == ValidityStatus.PENDING:

            return ValidityStatus.VALID, False

        if status == ValidityStatus.VALID:

            return status, enabled

        raise ValueError(
            "Record cannot be approved"
        )

    # Activation

    if status != ValidityStatus.VALID:

        raise ValueError(
            "Record must be approved before activation"
        )

    return status, True
