
import json

from datetime import datetime, timedelta, timezone

import pytest

from threat_intelligence.database import Database

from threat_intelligence import (
    ioc_manager,
    rule_manager
)

from threat_intelligence.audit_logger import (
    get_audit_logs
)

from threat_intelligence.backup_manager import (
    create_backup,
    restore_backup,
    verify_backup
)

from threat_intelligence.version_manager import (
    get_ioc_history,
    get_rule_history,
    rollback_ioc,
    rollback_rule
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "integration.db"
    )

    database.initialize()

    return database


@pytest.fixture
def rule_data():

    return {
        "rule": {
            "rule_id": "PROC-002",
            "rule_name": "Test Rule",
            "threat_category": "process_execution",
            "description": "Test conditions",
            "severity": "high",
            "enabled": True,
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
        "source": "Integration Test",
        "confidence": 0.85
    }


@pytest.fixture(params=["ioc", "rule"])
def case(request, rule_data):

    if request.param == "ioc":

        return (
            "ioc",
            ioc_manager,
            {
                "type": "ip",
                "category": "malicious_ip",
                "value": "192.0.2.10",
                "source": "Integration Test",
                "confidence": 0.85
            },
            lambda obj: obj.id,
            lambda obj: obj.enabled,
            get_ioc_history,
            rollback_ioc
        )

    return (
        "rule",
        rule_manager,
        rule_data,
        lambda obj: obj.rule.rule_id,
        lambda obj: obj.rule.enabled,
        get_rule_history,
        rollback_rule
    )


def test_full_secure_workflow(
    db,
    tmp_path,
    case
):

    kind, manager, data, get_id, enabled, history, rollback = case

    # Step 1: Create

    first = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(first)

    assert first.validity_status == "pending"
    assert not enabled(first)

    # Step 2: Approve

    second = getattr(
        manager,
        f"approve_{kind}"
    )(
        db,
        entity_id,
        expected_version=1
    )

    assert second.validity_status == "valid"
    assert not enabled(second)

    # Step 3: Enable

    third = getattr(
        manager,
        f"enable_{kind}"
    )(
        db,
        entity_id,
        expected_version=2
    )

    assert enabled(third)

    # Step 4: Update

    fourth = getattr(
        manager,
        f"update_{kind}"
    )(
        db,
        entity_id,
        {**data, "confidence": 0.95},
        expected_version=3
    )

    assert fourth.validity_status == "pending"
    assert not enabled(fourth)

    # Step 5: Rollback

    fifth = rollback(
        db,
        entity_id,
        3,
        expected_version=4
    )

    assert fifth.confidence == third.confidence
    assert fifth.validity_status == "pending"
    assert not enabled(fifth)

    # Step 6: Verify version history

    expected_history = [
        first,
        second,
        third,
        fourth,
        fifth
    ]

    assert history(
        db,
        entity_id
    ) == expected_history

    # Step 7: Verify audit logs

    logs = get_audit_logs(
        db,
        kind,
        entity_id
    )

    assert [log["action"] for log in logs] == [
        "create",
        "approve",
        "enable",
        "update",
        "rollback"
    ]

    assert all(
        log["result"] == "success"
        for log in logs
    )

    assert json.loads(
        logs[-1]["details"]
    )["target_version"] == 3

    # Step 8: Create backup

    backup = create_backup(
        db,
        tmp_path / "backups"
    )

    # Step 9: Restore backup

    restored_path = restore_backup(
        backup,
        tmp_path / "recovered.db"
    )

    restored_db = Database(restored_path)

    # Step 10: Verify recovered data

    assert getattr(
        manager,
        f"get_{kind}"
    )(
        restored_db,
        entity_id
    ) == fifth

    assert history(
        restored_db,
        entity_id
    ) == expected_history

    assert get_audit_logs(
        restored_db,
        kind,
        entity_id
    ) == logs

    verify_backup(restored_path)


@pytest.mark.parametrize("metadata", [
    {"version": 99},
    {"validity_status": "valid"},
    {"enabled": True}
])
def test_untrusted_management_metadata(
    db,
    case,
    metadata
):

    kind, manager, data, _, _, _, _ = case

    with pytest.raises(ValueError):

        getattr(
            manager,
            f"add_{kind}"
        )(
            db,
            {**data, **metadata}
        )

    assert getattr(
        manager,
        f"list_{kind}s"
    )(db) == []

    logs = get_audit_logs(db, kind)

    assert len(logs) == 1

    assert logs[0]["result"] == "failure"


def test_stale_client_cannot_overwrite(
    db,
    case
):

    kind, manager, data, get_id, _, history, _ = case

    first = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(first)

    # Simulate another client

    other_client = Database(db.db_path)

    observed = getattr(
        manager,
        f"get_{kind}"
    )(
        other_client,
        entity_id
    )

    # Client 1 updates the record

    updated = getattr(
        manager,
        f"update_{kind}"
    )(
        db,
        entity_id,
        {**data, "confidence": 0.95},
        expected_version=first.version
    )

    # Client 2 attempts to use an outdated version

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        getattr(
            manager,
            f"update_{kind}"
        )(
            other_client,
            entity_id,
            {**data, "confidence": 0.80},
            expected_version=observed.version
        )

    assert getattr(
        manager,
        f"get_{kind}"
    )(db, entity_id) == updated

    assert history(db, entity_id) == [
        first,
        updated
    ]

    assert get_audit_logs(
        db,
        kind,
        entity_id
    )[-1]["result"] == "failure"


def test_sql_metacharacters_are_stored_as_text(
    db,
    case
):

    kind, manager, data, get_id, _, _, _ = case

    source = "O'Reilly; -- research"

    item = getattr(
        manager,
        f"add_{kind}"
    )(
        db,
        {**data, "source": source}
    )

    stored = getattr(
        manager,
        f"get_{kind}"
    )(
        db,
        get_id(item)
    )

    assert stored.source == source

    assert len(db.get_tables()) == 5

    verify_backup(db.db_path)


def test_failed_nested_rollback_logs_once(
    db,
    case
):

    kind, manager, data, get_id, _, history, rollback = case

    first = getattr(
        manager,
        f"add_{kind}"
    )(db, data)

    entity_id = get_id(first)

    second = getattr(
        manager,
        f"update_{kind}"
    )(
        db,
        entity_id,
        data,
        expected_version=1
    )

    third = getattr(
        manager,
        f"update_{kind}"
    )(
        db,
        entity_id,
        data,
        expected_version=2
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        rollback(
            db,
            entity_id,
            1,
            expected_version=2
        )

    assert history(db, entity_id) == [
        first,
        second,
        third
    ]

    logs = get_audit_logs(
        db,
        kind,
        entity_id
    )

    assert len(logs) == 4

    assert logs[-1]["action"] == "rollback"

    assert logs[-1]["result"] == "failure"


def test_expired_active_rule_cannot_be_exported(
    db,
    rule_data,
    monkeypatch
):

    expires = (
        datetime.now(timezone.utc)
        + timedelta(days=1)
    )

    rule = rule_manager.add_rule(
        db,
        {
            **rule_data,
            "expires_at": expires
        }
    )

    rule_id = rule.rule.rule_id

    rule_manager.approve_rule(
        db,
        rule_id,
        expected_version=1
    )

    rule_manager.enable_rule(
        db,
        rule_id,
        expected_version=2
    )

    active = rule_manager.get_rule(
        db,
        rule_id
    )

    assert active.export_rule()["enabled"] is True

    monkeypatch.setattr(
        "threat_intelligence.schemas.utc_now",
        lambda: expires + timedelta(seconds=1)
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        active.export_rule()
