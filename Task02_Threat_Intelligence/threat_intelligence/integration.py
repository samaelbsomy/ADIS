
import json

from pathlib import Path

from threat_intelligence.database import Database

from threat_intelligence.schemas import (
    IOC,
    IOCType,
    DetectionModule,
    utc_now
)

from threat_intelligence.rule_manager import (
    _row_to_managed_rule
)

from threat_intelligence.validator import (
    validate_ioc,
    validate_rule
)


def _not_expired(expires_at, now):

    if expires_at is None:

        return True

    if expires_at.utcoffset() is None:

        raise ValueError(
            "Expiration must include timezone"
        )

    return expires_at > now


def _active_iocs(
    conn,
    now,
    ioc_type=None
):

    query = """
        SELECT * FROM iocs
        WHERE enabled = 1
        AND validity_status = 'valid'
    """

    params = []

    if ioc_type is not None:

        query += " AND type = ?"

        params.append(
            IOCType(ioc_type).value
        )

    query += " ORDER BY id"

    result = []

    for row in conn.execute(query, params):

        ioc = IOC.model_validate(dict(row))

        # Exclude expired IOCs

        if not _not_expired(ioc.expires_at, now):

            continue

        # Revalidate before exporting

        validated = validate_ioc(
            ioc.model_dump(include={
                "type",
                "category",
                "value",
                "source",
                "confidence",
                "expires_at"
            })
        )

        if validated.value != ioc.value:

            raise ValueError(
                "Active IOC is not normalized"
            )

        result.append(
            ioc.model_dump(mode="json")
        )

    return result


def _active_rules(
    conn,
    now,
    module=None
):

    query = """
        SELECT * FROM rules
        WHERE enabled = 1
        AND validity_status = 'valid'
    """

    params = []

    if module is not None:

        query += " AND module = ?"

        params.append(
            DetectionModule(module).value
        )

    query += " ORDER BY rule_id"

    result = []

    for row in conn.execute(query, params):

        managed = _row_to_managed_rule(row)

        # Exclude expired rules

        if not _not_expired(managed.expires_at, now):

            continue

        # Revalidate before exporting

        validate_rule(
            managed.model_dump(include={
                "rule",
                "module",
                "source",
                "confidence",
                "expires_at"
            })
        )

        result.append(managed)

    return result


def get_active_iocs(
    db: Database,
    ioc_type: str | IOCType | None = None
) -> list[dict]:

    with db.connection() as conn:

        conn.execute(
            "PRAGMA query_only = ON"
        )

        return _active_iocs(
            conn,
            utc_now(),
            ioc_type
        )


def get_active_rules(
    db: Database,
    module: str | DetectionModule | None = None
) -> list[dict]:

    with db.connection() as conn:

        conn.execute(
            "PRAGMA query_only = ON"
        )

        managed_rules = _active_rules(
            conn,
            utc_now(),
            module
        )

        return [
            managed.export_rule()
            for managed in managed_rules
        ]


def get_knowledge_base(
    db: Database
) -> dict:

    with db.connection() as conn:

        conn.execute(
            "PRAGMA query_only = ON"
        )

        conn.execute("BEGIN")

        now = utc_now()

        iocs = _active_iocs(conn, now)

        managed_rules = _active_rules(
            conn,
            now
        )

        return {
            "schema_version": 1,

            "generated_at": now.isoformat(),

            "iocs": iocs,

            "rules": [
                managed.export_rule()
                for managed in managed_rules
            ],

            "rule_metadata": {
                managed.rule.rule_id: managed.model_dump(
                    mode="json",
                    exclude={"rule"}
                )

                for managed in managed_rules
            }
        }


def export_knowledge_base(
    db: Database,
    destination: str | Path
) -> Path:

    payload = json.dumps(
        get_knowledge_base(db),
        indent=2,
        ensure_ascii=False,
        allow_nan=False
    )

    path = Path(destination)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Never overwrite existing files

    file = path.open(
        "x",
        encoding="utf-8"
    )

    try:

        with file:

            file.write(payload)

    except Exception:

        path.unlink(missing_ok=True)

        raise

    return path
