
import json
import sqlite3

import pytest

from threat_intelligence.database import Database

from threat_intelligence import (
    ioc_manager,
    rule_manager
)

from threat_intelligence.audit_logger import (
    get_audit_logs
)

from threat_intelligence.version_manager import (
    rollback_ioc,
    rollback_rule,
    get_ioc_history,
    get_rule_history
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "audit.db"
    )

    database.initialize()

    return database


@pytest.fixture(params=["ioc", "rule"])
def case(request):

    if request.param == "ioc":

        return (
            "ioc",
            ioc_manager,
            {
                "type": "ip",
                "category": "malicious_ip",
                "value": "192.0.2.10",
                "source": "Test Source",
                "confidence": 0.85
            },
            lambda item: item.id,
            rollback_ioc,
            get_ioc_history
        )

    return (
        "rule",
        rule_manager,
        {
            "rule": {
                "rule_id": "PROC-002",
                "rule_name": "Test Rule",
                "threat_category": "process_execution",
                "description": "Test conditions",
                "severity": "high",
                "enabled": False,
                "detection": {
                    "type": "command_pattern",
                    "conditions": {
                        "download_tool": ["curl", "wget"],
                        "pipe_operator": "|",
                        "shell_interpreter": ["sh", "bash"]
                    }
                },
                "response": {
                    "action": "investigate"
                }
            },
            "module": "process",
            "source": "Test Source",
            "confidence": 0.85
        },
        lambda item: item.rule.rule_id,
        rollback_rule,
        get_rule_history
    )


def test_audit_create(db, case):

    kind, manager, data, get_id, _, _ = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    logs = get_audit_logs(
        db,
        kind,
        get_id(saved)
    )

    assert len(logs) == 1
    assert logs[0]["action"] == "create"
    assert logs[0]["result"] == "success"

    assert json.loads(
        logs[0]["details"]
    )["version"] == 1


def test_audit_failed_create(db, case):

    kind, manager, data, _, _, _ = case

    with pytest.raises(ValueError):

        getattr(
            manager,
            f"add_{kind}"
        )(
            db,
            {**data, "confidence": -1}
        )

    logs = get_audit_logs(db, kind)

    assert len(logs) == 1
    assert logs[0]["action"] == "create"
    assert logs[0]["result"] == "failure"

    assert "error" in json.loads(
        logs[0]["details"]
    )


def test_audit_lifecycle(db, case):

    kind, manager, data, get_id, _, _ = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(saved)

    for version, action in enumerate(
        ["approve", "enable", "disable", "delete"],
        start=1
    ):

        getattr(
            manager,
            f"{action}_{kind}"
        )(
            db,
            entity_id,
            expected_version=version
        )

    logs = get_audit_logs(
        db,
        kind,
        entity_id
    )

    assert [log["action"] for log in logs] == [
        "create",
        "approve",
        "enable",
        "disable",
        "retire"
    ]

    assert all(
        log["result"] == "success"
        for log in logs
    )


def test_audit_no_change(db, case):

    kind, manager, data, get_id, _, _ = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(saved)

    getattr(
        manager,
        f"disable_{kind}"
    )(
        db,
        entity_id,
        expected_version=1
    )

    log = get_audit_logs(
        db,
        kind,
        entity_id
    )[-1]

    assert log["result"] == "success"

    assert json.loads(log["details"]) == {
        "version": 1,
        "changed": False
    }


def test_audit_rollback(db, case):

    kind, manager, data, get_id, rollback, _ = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(saved)

    getattr(
        manager,
        f"update_{kind}"
    )(
        db,
        entity_id,
        data,
        expected_version=1
    )

    rollback(
        db,
        entity_id,
        1,
        expected_version=2
    )

    logs = get_audit_logs(
        db,
        kind,
        entity_id
    )

    assert [log["action"] for log in logs] == [
        "create",
        "update",
        "rollback"
    ]

    assert json.loads(logs[-1]["details"]) == {
        "version": 3,
        "changed": True,
        "target_version": 1
    }


def test_audit_failed_rollback(db, case):

    kind, manager, data, get_id, rollback, history = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(saved)

    with pytest.raises(ValueError):

        rollback(
            db,
            entity_id,
            1,
            expected_version=1
        )

    logs = get_audit_logs(
        db,
        kind,
        entity_id
    )

    assert len(logs) == 2
    assert logs[-1]["action"] == "rollback"
    assert logs[-1]["result"] == "failure"

    assert history(db, entity_id) == [saved]


def test_audit_version_conflict(db, case):

    kind, manager, data, get_id, _, history = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(saved)

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        getattr(
            manager,
            f"update_{kind}"
        )(
            db,
            entity_id,
            data,
            expected_version=99
        )

    log = get_audit_logs(
        db,
        kind,
        entity_id
    )[-1]

    assert log["action"] == "update"
    assert log["result"] == "failure"

    assert history(db, entity_id) == [saved]


def test_audit_failure_rolls_back_update(db, case):

    kind, manager, data, get_id, _, history = case

    first = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(first)

    with db.connection() as conn:

        conn.execute("""
            CREATE TRIGGER reject_success_audit
            BEFORE INSERT ON audit_logs
            WHEN NEW.result = 'success'
            BEGIN
                SELECT RAISE(ABORT, 'Audit error');
            END
        """)

    with pytest.raises(sqlite3.IntegrityError):

        getattr(
            manager,
            f"update_{kind}"
        )(
            db,
            entity_id,
            data,
            expected_version=1
        )

    assert history(db, entity_id) == [first]

    assert getattr(
        manager,
        f"get_{kind}"
    )(db, entity_id) == first

    assert get_audit_logs(
        db,
        kind,
        entity_id
    )[-1]["result"] == "failure"


def test_audit_filter(db, case):

    kind, manager, data, get_id, _, _ = case

    saved = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    assert len(get_audit_logs(db)) == 1

    assert len(
        get_audit_logs(
            db,
            kind,
            get_id(saved)
        )
    ) == 1

    assert get_audit_logs(
        db,
        kind,
        "MISSING-ID"
    ) == []

    assert get_audit_logs(
        db,
        "unknown"
    ) == []
