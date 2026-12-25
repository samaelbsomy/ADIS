from threat_intelligence.audit_logger import audited
from threat_intelligence.schemas import (
    IOC,
    ManagedRule,
    utc_now
)


def record_ioc_version(conn, ioc: IOC) -> None:

    row = conn.execute("""
        SELECT snapshot
        FROM ioc_versions
        WHERE ioc_id = ? AND version = ?
    """, (
        ioc.id,
        ioc.version
    )).fetchone()

    if row is not None:

        if IOC.model_validate_json(
            row["snapshot"]
        ) != ioc:

            raise ValueError(
                "IOC version history is inconsistent"
            )

        return

    conn.execute("""
        INSERT INTO ioc_versions (
            ioc_id,
            version,
            snapshot,
            recorded_at
        )
        VALUES (?, ?, ?, ?)
    """, (
        ioc.id,
        ioc.version,
        ioc.model_dump_json(),
        utc_now().isoformat()
    ))


def record_rule_version(
    conn,
    managed: ManagedRule
) -> None:

    row = conn.execute("""
        SELECT snapshot
        FROM rule_versions
        WHERE rule_id = ? AND version = ?
    """, (
        managed.rule.rule_id,
        managed.version
    )).fetchone()

    if row is not None:

        if ManagedRule.model_validate_json(
            row["snapshot"]
        ) != managed:

            raise ValueError(
                "Rule version history is inconsistent"
            )

        return

    conn.execute("""
        INSERT INTO rule_versions (
            rule_id,
            version,
            snapshot,
            recorded_at
        )
        VALUES (?, ?, ?, ?)
    """, (
        managed.rule.rule_id,
        managed.version,
        managed.model_dump_json(),
        utc_now().isoformat()
    ))


from threat_intelligence.database import Database


def _read_ioc_snapshot(row, ioc_id):

    ioc = IOC.model_validate_json(
        row["snapshot"]
    )

    if (
        ioc.id != ioc_id
        or ioc.version != row["version"]
    ):

        raise ValueError(
            "Inconsistent IOC snapshot"
        )

    return ioc


def _read_rule_snapshot(row, rule_id):

    managed = ManagedRule.model_validate_json(
        row["snapshot"]
    )

    if (
        managed.rule.rule_id != rule_id
        or managed.version != row["version"]
    ):

        raise ValueError(
            "Inconsistent rule snapshot"
        )

    return managed


def get_ioc_history(
    db: Database,
    ioc_id: str
) -> list[IOC]:

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT version, snapshot
            FROM ioc_versions
            WHERE ioc_id = ?
            ORDER BY version
        """, (ioc_id,)).fetchall()

    return [
        _read_ioc_snapshot(row, ioc_id)
        for row in rows
    ]


def get_rule_history(
    db: Database,
    rule_id: str
) -> list[ManagedRule]:

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT version, snapshot
            FROM rule_versions
            WHERE rule_id = ?
            ORDER BY version
        """, (rule_id,)).fetchall()

    return [
        _read_rule_snapshot(row, rule_id)
        for row in rows
    ]


def get_ioc_version(
    db: Database,
    ioc_id: str,
    version: int
) -> IOC | None:

    with db.connection() as conn:

        row = conn.execute("""
            SELECT version, snapshot
            FROM ioc_versions
            WHERE ioc_id = ?
            AND version = ?
        """, (
            ioc_id,
            version
        )).fetchone()

    return (
        _read_ioc_snapshot(row, ioc_id)
        if row is not None else None
    )


def get_rule_version(
    db: Database,
    rule_id: str,
    version: int
) -> ManagedRule | None:

    with db.connection() as conn:

        row = conn.execute("""
            SELECT version, snapshot
            FROM rule_versions
            WHERE rule_id = ?
            AND version = ?
        """, (
            rule_id,
            version
        )).fetchone()

    return (
        _read_rule_snapshot(row, rule_id)
        if row is not None else None
    )


def backfill_current_versions(
    db: Database
) -> None:

    from threat_intelligence.rule_manager import (
        _row_to_managed_rule
    )

    with db.connection() as conn:

        conn.execute("BEGIN IMMEDIATE")

        for row in conn.execute(
            "SELECT * FROM iocs"
        ).fetchall():

            record_ioc_version(
                conn,
                IOC.model_validate(dict(row))
            )

        for row in conn.execute(
            "SELECT * FROM rules"
        ).fetchall():

            record_rule_version(
                conn,
                _row_to_managed_rule(row)
            )


@audited("ioc", "rollback")
def rollback_ioc(
    db: Database,
    ioc_id: str,
    target_version: int,
    *,
    expected_version: int
) -> IOC:

    from threat_intelligence.ioc_manager import update_ioc

    # Validate target version

    if not 1 <= target_version < expected_version:
        raise ValueError(
            "Rollback target must be an older version"
        )

    # Retrieve historical version

    snapshot = get_ioc_version(
        db,
        ioc_id,
        target_version
    )

    if snapshot is None:
        raise ValueError("IOC version not found")

    # Extract allowed fields

    data = snapshot.model_dump(include={
        "type",
        "category",
        "value",
        "source",
        "confidence",
        "expires_at"
    })

    # Restore data as a new version

    return update_ioc(
        db,
        ioc_id,
        data,
        expected_version=expected_version
    )

@audited("rule", "rollback")
def rollback_rule(
    db: Database,
    rule_id: str,
    target_version: int,
    *,
    expected_version: int
) -> ManagedRule:

    from threat_intelligence.rule_manager import update_rule

    # Validate target version

    if not 1 <= target_version < expected_version:
        raise ValueError(
            "Rollback target must be an older version"
        )

    # Retrieve historical version

    snapshot = get_rule_version(
        db,
        rule_id,
        target_version
    )

    if snapshot is None:
        raise ValueError("Rule version not found")

    # Extract allowed fields

    data = snapshot.model_dump(include={
        "rule",
        "module",
        "source",
        "confidence",
        "expires_at"
    })

    # Restore data as a new version

    return update_rule(
        db,
        rule_id,
        data,
        expected_version=expected_version
    )
