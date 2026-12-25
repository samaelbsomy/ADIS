
import json
import logging

from contextvars import ContextVar
from functools import wraps
from inspect import signature

from threat_intelligence.database import Database
from threat_intelligence.schemas import utc_now


_current_operation = ContextVar(
    "audit_operation",
    default=None
)


def _write_log(
    conn,
    entity_type,
    entity_id,
    action,
    result,
    details
):

    conn.execute("""
        INSERT INTO audit_logs (
            entity_type,
            entity_id,
            action,
            result,
            details,
            timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        entity_type,
        entity_id,
        action,
        result,
        json.dumps(details),
        utc_now().isoformat()
    ))


def audited(entity_type, action=None):

    def decorator(func):

        func_signature = signature(func)

        @wraps(func)
        def wrapper(*args, **kwargs):

            # Avoid duplicate logs during rollback

            if _current_operation.get() is not None:

                return func(*args, **kwargs)

            arguments = func_signature.bind(
                *args,
                **kwargs
            ).arguments

            db = arguments["db"]

            operation = {
                "entity_type": entity_type,
                "entity_id": arguments.get(
                    f"{entity_type}_id"
                ),
                "action": action or arguments.get(
                    "action"
                ),
                "target_version": arguments.get(
                    "target_version"
                )
            }

            token = _current_operation.set(operation)

            try:

                return func(*args, **kwargs)

            except Exception as exc:

                # Original transaction has rolled back

                details = {
                    "error": type(exc).__name__
                }

                if operation["target_version"] is not None:

                    details["target_version"] = (
                        operation["target_version"]
                    )

                try:

                    with db.connection() as conn:

                        _write_log(
                            conn,
                            entity_type,
                            operation["entity_id"],
                            operation["action"],
                            "failure",
                            details
                        )

                except Exception:

                    logging.getLogger(__name__).error(
                        "Failed to persist audit event"
                    )

                    exc.add_note(
                        "Audit failure could not be persisted"
                    )

                raise

            finally:

                _current_operation.reset(token)

        return wrapper

    return decorator


def audit_success(
    conn,
    entity_id: str,
    version: int,
    *,
    changed: bool = True
) -> None:

    operation = _current_operation.get()

    if operation is None:

        raise RuntimeError("Missing audit operation")

    details = {
        "version": version,
        "changed": changed
    }

    if operation["target_version"] is not None:

        details["target_version"] = (
            operation["target_version"]
        )

    _write_log(
        conn,
        operation["entity_type"],
        entity_id,
        operation["action"],
        "success",
        details
    )


def get_audit_logs(
    db: Database,
    entity_type: str | None = None,
    entity_id: str | None = None
) -> list[dict]:

    query = "SELECT * FROM audit_logs WHERE 1 = 1"

    params = []

    if entity_type is not None:

        query += " AND entity_type = ?"

        params.append(entity_type)

    if entity_id is not None:

        query += " AND entity_id = ?"

        params.append(entity_id)

    query += " ORDER BY log_id"

    with db.connection() as conn:

        rows = conn.execute(
            query,
            params
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]
