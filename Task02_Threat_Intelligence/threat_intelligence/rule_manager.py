
from threat_intelligence.database import Database

from threat_intelligence.schemas import (
    ManagedRule,
    RuleCreate,
    ADISRule,
    DetectionModule,
    utc_now
)

from threat_intelligence.validator import (
    validate_rule,
    ensure_unique_rule
)

from threat_intelligence.version_manager import (
    record_rule_version
)

from threat_intelligence.lifecycle import next_state

from threat_intelligence.audit_logger import (
    audited,
    audit_success
)


@audited("rule", "create")
def add_rule(
    db: Database,
    data: dict | RuleCreate
) -> ManagedRule:

    # Validate incoming rule

    managed = validate_rule(data)

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        # Recheck expiration

        if (
            managed.expires_at is not None
            and managed.expires_at <= utc_now()
        ):
            raise ValueError("Rule is expired")

        # Check rule duplicates

        ensure_unique_rule(conn, managed)

        # Store managed rule

        conn.execute("""
            INSERT INTO rules (
                rule_id,
                module,
                rule_json,
                source,
                confidence,
                version,
                enabled,
                validity_status,
                created_at,
                updated_at,
                expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            managed.rule.rule_id,
            managed.module.value,
            managed.rule.model_dump_json(),
            managed.source,
            managed.confidence,
            managed.version,
            int(managed.rule.enabled),
            managed.validity_status.value,
            managed.created_at.isoformat(),
            managed.updated_at.isoformat(),
            managed.expires_at.isoformat()
            if managed.expires_at else None
        ))

        # Save initial version

        record_rule_version(conn, managed)

        # NEW: Record successful creation

        audit_success(
            conn,
            managed.rule.rule_id,
            managed.version
        )

    return managed


def _row_to_managed_rule(
    row
) -> ManagedRule:

    rule = ADISRule.model_validate_json(
        row["rule_json"]
    )

    # Check database consistency

    if (
        rule.rule_id != row["rule_id"]
        or int(rule.enabled) != row["enabled"]
    ):

        raise ValueError(
            "Inconsistent stored rule"
        )

    fields = dict(row)

    fields.pop("rule_id")

    fields.pop("enabled")

    fields.pop("rule_json")

    fields["rule"] = rule

    return ManagedRule.model_validate(
        fields
    )


def get_rule(
    db: Database,
    rule_id: str
) -> ManagedRule | None:

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?",
            (rule_id,)
        ).fetchone()

    if row is None:

        return None

    return _row_to_managed_rule(row)


def list_rules(
    db: Database,
    module: str | DetectionModule | None = None
) -> list[ManagedRule]:

    query = "SELECT * FROM rules"

    params = ()

    if module is not None:

        query += " WHERE module = ?"

        params = (
            DetectionModule(module).value,
        )

    query += " ORDER BY rule_id"

    with db.connection() as conn:

        rows = conn.execute(
            query,
            params
        ).fetchall()

    return [
        _row_to_managed_rule(row)
        for row in rows
    ]


@audited("rule", "update")
def update_rule(
    db: Database,
    rule_id: str,
    data: dict | RuleCreate,
    *,
    expected_version: int
) -> ManagedRule:

    candidate = validate_rule(data)

    if candidate.rule.rule_id != rule_id:

        raise ValueError(
            "Rule ID cannot be changed"
        )

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?",
            (rule_id,)
        ).fetchone()

        if row is None:

            raise ValueError("Rule not found")

        old = _row_to_managed_rule(row)

        if old.version != expected_version:

            raise ValueError("Rule version conflict")

        now = utc_now()

        if (
            candidate.expires_at is not None
            and candidate.expires_at <= now
        ):
            raise ValueError("Rule is expired")

        fields = candidate.model_dump()

        fields.update(
            version=old.version + 1,
            created_at=old.created_at,
            updated_at=now
        )

        updated = ManagedRule.model_validate(
            fields
        )

        # Check duplicates

        ensure_unique_rule(
            conn,
            updated,
            exclude_id=rule_id
        )

        # Save old version

        record_rule_version(conn, old)

        # Update current rule

        conn.execute("""
            UPDATE rules SET
                module = ?,
                rule_json = ?,
                source = ?,
                confidence = ?,
                version = ?,
                enabled = ?,
                validity_status = ?,
                updated_at = ?,
                expires_at = ?
            WHERE rule_id = ?
        """, (
            updated.module.value,
            updated.rule.model_dump_json(),
            updated.source,
            updated.confidence,
            updated.version,
            int(updated.rule.enabled),
            updated.validity_status.value,
            updated.updated_at.isoformat(),
            updated.expires_at.isoformat()
            if updated.expires_at else None,
            rule_id
        ))

        # Save new version

        record_rule_version(conn, updated)

        # NEW: Record successful update

        audit_success(
            conn,
            rule_id,
            updated.version
        )

    return updated


@audited("rule")
def _change_rule_state(
    db: Database,
    rule_id: str,
    action: str,
    *,
    expected_version: int
) -> ManagedRule:

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?",
            (rule_id,)
        ).fetchone()

        if row is None:

            raise ValueError("Rule not found")

        old = _row_to_managed_rule(row)

        # Check expected version

        if old.version != expected_version:

            raise ValueError("Rule version conflict")

        # Calculate new state

        status, enabled = next_state(
            old.validity_status,
            old.rule.enabled,
            old.expires_at,
            action
        )

        # Revalidate before approval or activation

        if action in ("approve", "enable"):

            validate_rule(
                old.model_dump(include={
                    "rule",
                    "module",
                    "source",
                    "confidence",
                    "expires_at"
                })
            )

            ensure_unique_rule(
                conn,
                old,
                exclude_id=rule_id
            )

        # No changes required

        if (
            status == old.validity_status
            and enabled == old.rule.enabled
        ):

            # NEW: Record operation without changing version

            audit_success(
                conn,
                rule_id,
                old.version,
                changed=False
            )

            return old

        # Update rule and management metadata

        fields = old.model_dump()

        fields["rule"]["enabled"] = enabled

        fields.update(
            validity_status=status,
            version=old.version + 1,
            updated_at=utc_now()
        )

        updated = ManagedRule.model_validate(fields)

        # Save old version

        record_rule_version(conn, old)

        # Synchronize database column and JSON

        conn.execute("""
            UPDATE rules SET
                rule_json = ?,
                validity_status = ?,
                enabled = ?,
                version = ?,
                updated_at = ?
            WHERE rule_id = ?
        """, (
            updated.rule.model_dump_json(),
            status.value,
            int(enabled),
            updated.version,
            updated.updated_at.isoformat(),
            rule_id
        ))

        # Save new version

        record_rule_version(conn, updated)

        # NEW: Record successful lifecycle operation

        audit_success(
            conn,
            rule_id,
            updated.version
        )

    return updated


def approve_rule(
    db: Database,
    rule_id: str,
    *,
    expected_version: int
) -> ManagedRule:

    return _change_rule_state(
        db,
        rule_id,
        "approve",
        expected_version=expected_version
    )


def enable_rule(
    db: Database,
    rule_id: str,
    *,
    expected_version: int
) -> ManagedRule:

    return _change_rule_state(
        db,
        rule_id,
        "enable",
        expected_version=expected_version
    )


def disable_rule(
    db: Database,
    rule_id: str,
    *,
    expected_version: int
) -> ManagedRule:

    return _change_rule_state(
        db,
        rule_id,
        "disable",
        expected_version=expected_version
    )


def delete_rule(
    db: Database,
    rule_id: str,
    *,
    expected_version: int
) -> ManagedRule:
    """
    Retire a rule without deleting its
    record or version history.
    """

    return _change_rule_state(
        db,
        rule_id,
        "retire",
        expected_version=expected_version
    )
