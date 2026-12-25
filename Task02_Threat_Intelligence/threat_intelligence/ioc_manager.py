from threat_intelligence.database import Database
from threat_intelligence.audit_logger import (
    audited,
    audit_success
)


from threat_intelligence.schemas import (
    IOC,
    IOCCreate,
    IOCType,
    utc_now
)

from threat_intelligence.validator import (
    validate_ioc,
    ensure_unique_ioc
)

from threat_intelligence.version_manager import (
    record_ioc_version
)

from threat_intelligence.lifecycle import next_state

@audited("ioc", "create")
def add_ioc(
    db: Database,
    data: dict | IOCCreate
) -> IOC:

    # Validate incoming data

    ioc = validate_ioc(data)

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        # Recheck expiration inside transaction

        if (
            ioc.expires_at is not None
            and ioc.expires_at <= utc_now()
        ):
            raise ValueError("IOC is expired")

        # Check duplicates

        ensure_unique_ioc(conn, ioc)

        # Store IOC

        conn.execute("""
            INSERT INTO iocs (
                id,
                type,
                category,
                value,
                source,
                confidence,
                version,
                enabled,
                validity_status,
                created_at,
                updated_at,
                expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ioc.id,
            ioc.type.value,
            ioc.category.value,
            ioc.value,
            ioc.source,
            ioc.confidence,
            ioc.version,
            int(ioc.enabled),
            ioc.validity_status.value,
            ioc.created_at.isoformat(),
            ioc.updated_at.isoformat(),
            ioc.expires_at.isoformat()
            if ioc.expires_at else None
        ))
        record_ioc_version(conn, ioc)

        audit_success(conn, ioc.id, ioc.version)

    return ioc


def get_ioc(
    db: Database,
    ioc_id: str
) -> IOC | None:

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM iocs WHERE id = ?",
            (ioc_id,)
        ).fetchone()

    if row is None:

        return None

    return IOC.model_validate(dict(row))


def list_iocs(
    db: Database,
    ioc_type: str | IOCType | None = None
) -> list[IOC]:

    query = "SELECT * FROM iocs"

    params = ()

    if ioc_type is not None:

        query += " WHERE type = ?"

        params = (
            IOCType(ioc_type).value,
        )

    query += " ORDER BY id"

    with db.connection() as conn:

        rows = conn.execute(
            query,
            params
        ).fetchall()

    return [
        IOC.model_validate(dict(row))
        for row in rows
    ]

@audited("ioc", "update")
def update_ioc(
    db: Database,
    ioc_id: str,
    data: dict | IOCCreate,
    *,
    expected_version: int
) -> IOC:

    candidate = validate_ioc(data)

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT * FROM iocs WHERE id = ?",
            (ioc_id,)
        ).fetchone()

        if row is None:

            raise ValueError("IOC not found")

        old = IOC.model_validate(dict(row))

        if old.version != expected_version:

            raise ValueError("IOC version conflict")

        now = utc_now()

        if (
            candidate.expires_at is not None
            and candidate.expires_at <= now
        ):
            raise ValueError("IOC is expired")

        # Preserve internal metadata

        fields = candidate.model_dump()

        fields.update(
            id=old.id,
            version=old.version + 1,
            created_at=old.created_at,
            updated_at=now
        )

        updated = IOC.model_validate(fields)

        # Exclude the current IOC from duplicate checking

        ensure_unique_ioc(
            conn,
            updated,
            exclude_id=ioc_id
        )

        # Save previous version

        record_ioc_version(conn, old)

        # Update current record

        conn.execute("""
            UPDATE iocs SET
                type = ?,
                category = ?,
                value = ?,
                source = ?,
                confidence = ?,
                version = ?,
                enabled = ?,
                validity_status = ?,
                updated_at = ?,
                expires_at = ?
            WHERE id = ?
        """, (
            updated.type.value,
            updated.category.value,
            updated.value,
            updated.source,
            updated.confidence,
            updated.version,
            int(updated.enabled),
            updated.validity_status.value,
            updated.updated_at.isoformat(),
            updated.expires_at.isoformat()
            if updated.expires_at else None,
            ioc_id
        ))

        record_ioc_version(conn, updated)

        audit_success(conn, ioc_id, updated.version)

    return updated

@audited("ioc")
def _change_ioc_state(
    db: Database,
    ioc_id: str,
    action: str,
    *,
    expected_version: int
) -> IOC:

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT * FROM iocs WHERE id = ?",
            (ioc_id,)
        ).fetchone()

        if row is None:

            raise ValueError("IOC not found")

        old = IOC.model_validate(dict(row))

        # Check expected version

        if old.version != expected_version:

            raise ValueError("IOC version conflict")

        # Calculate new state

        status, enabled = next_state(
            old.validity_status,
            old.enabled,
            old.expires_at,
            action
        )

        # Revalidate before approval or activation

        if action in ("approve", "enable"):

            validated = validate_ioc(
                old.model_dump(include={
                    "type",
                    "category",
                    "value",
                    "source",
                    "confidence",
                    "expires_at"
                })
            )

            if validated.value != old.value:

                raise ValueError(
                    "IOC needs normalization through update"
                )

            ensure_unique_ioc(
                conn,
                old,
                exclude_id=ioc_id
            )

        # No changes required

                # No changes required

        if (
            status == old.validity_status
            and enabled == old.enabled
        ):

            audit_success(
                conn,
                ioc_id,
                old.version,
                changed=False
            )

            return old

        # Update internal metadata

        fields = old.model_dump()

        fields.update(
            validity_status=status,
            enabled=enabled,
            version=old.version + 1,
            updated_at=utc_now()
        )

        updated = IOC.model_validate(fields)

        # Save old version

        record_ioc_version(conn, old)

        # Update database record

        conn.execute("""
            UPDATE iocs SET
                validity_status = ?,
                enabled = ?,
                version = ?,
                updated_at = ?
            WHERE id = ?
        """, (
            status.value,
            int(enabled),
            updated.version,
            updated.updated_at.isoformat(),
            ioc_id
        ))

        record_ioc_version(conn, updated)

        audit_success(conn, ioc_id, updated.version)

    return updated


def approve_ioc(
    db: Database,
    ioc_id: str,
    *,
    expected_version: int
) -> IOC:

    return _change_ioc_state(
        db,
        ioc_id,
        "approve",
        expected_version=expected_version
    )


def enable_ioc(
    db: Database,
    ioc_id: str,
    *,
    expected_version: int
) -> IOC:

    return _change_ioc_state(
        db,
        ioc_id,
        "enable",
        expected_version=expected_version
    )


def disable_ioc(
    db: Database,
    ioc_id: str,
    *,
    expected_version: int
) -> IOC:

    return _change_ioc_state(
        db,
        ioc_id,
        "disable",
        expected_version=expected_version
    )


def delete_ioc(
    db: Database,
    ioc_id: str,
    *,
    expected_version: int
) -> IOC:
    """
    Retire an IOC without deleting its
    record or version history.
    """

    return _change_ioc_state(
        db,
        ioc_id,
        "retire",
        expected_version=expected_version
    )
