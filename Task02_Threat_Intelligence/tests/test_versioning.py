
import sqlite3

import pytest

from threat_intelligence.database import Database

from threat_intelligence.ioc_manager import (
    add_ioc,
    update_ioc
)

from threat_intelligence.rule_manager import (
    add_rule,
    update_rule
)

from threat_intelligence.version_manager import (
    get_ioc_history,
    get_rule_history,
    get_ioc_version,
    get_rule_version,
    backfill_current_versions
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "versions.db"
    )

    database.initialize()

    return database


@pytest.fixture
def ioc_data():

    return {
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.10",
        "source": "Test Source",
        "confidence": 0.85
    }


@pytest.fixture
def rule_data():

    return {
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
    }


def test_initial_ioc_version(db, ioc_data):

    saved = add_ioc(db, ioc_data)

    assert get_ioc_history(
        db,
        saved.id
    ) == [saved]


def test_initial_rule_version(db, rule_data):

    saved = add_rule(db, rule_data)

    assert get_rule_history(
        db,
        saved.rule.rule_id
    ) == [saved]


def test_ioc_history_order(db, ioc_data):

    first = add_ioc(db, ioc_data)

    second = update_ioc(
        db,
        first.id,
        {
            **ioc_data,
            "confidence": 0.95
        },
        expected_version=1
    )

    assert get_ioc_history(
        db,
        first.id
    ) == [
        first,
        second
    ]


def test_rule_history_order(db, rule_data):

    first = add_rule(db, rule_data)

    second = update_rule(
        db,
        first.rule.rule_id,
        {
            **rule_data,
            "confidence": 0.95
        },
        expected_version=1
    )

    assert get_rule_history(
        db,
        first.rule.rule_id
    ) == [
        first,
        second
    ]


def test_get_ioc_version(db, ioc_data):

    saved = add_ioc(db, ioc_data)

    assert get_ioc_version(
        db,
        saved.id,
        1
    ) == saved

    assert get_ioc_version(
        db,
        saved.id,
        99
    ) is None

    assert get_ioc_history(
        db,
        "MISSING-ID"
    ) == []


def test_get_rule_version(db, rule_data):

    saved = add_rule(db, rule_data)

    assert get_rule_version(
        db,
        saved.rule.rule_id,
        1
    ) == saved

    assert get_rule_version(
        db,
        saved.rule.rule_id,
        99
    ) is None

    assert get_rule_history(
        db,
        "MISSING-ID"
    ) == []


def test_backfill_existing_records(
    db,
    ioc_data,
    rule_data
):

    ioc = add_ioc(db, ioc_data)

    rule = add_rule(db, rule_data)

    # Simulate older records without history

    with db.connection() as conn:

        conn.execute(
            "DELETE FROM ioc_versions"
        )

        conn.execute(
            "DELETE FROM rule_versions"
        )

    backfill_current_versions(db)

    backfill_current_versions(db)

    assert get_ioc_history(
        db,
        ioc.id
    ) == [ioc]

    assert get_rule_history(
        db,
        rule.rule.rule_id
    ) == [rule]


def test_detect_inconsistent_snapshot(
    db,
    ioc_data
):

    saved = add_ioc(db, ioc_data)

    with db.connection() as conn:

        conn.execute("""
            UPDATE ioc_versions
            SET snapshot = ?
            WHERE ioc_id = ?
            AND version = 1
        """, (
            saved.model_copy(
                update={"version": 2}
            ).model_dump_json(),
            saved.id
        ))

    with pytest.raises(
        ValueError,
        match="Inconsistent IOC snapshot"
    ):

        get_ioc_version(
            db,
            saved.id,
            1
        )


@pytest.mark.parametrize(
    "entity",
    ["ioc", "rule"]
)
def test_create_rolls_back_if_history_fails(
    db,
    ioc_data,
    rule_data,
    entity
):

    with db.connection() as conn:

        conn.execute(f"""
            CREATE TRIGGER reject_history
            BEFORE INSERT ON {entity}_versions
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated failure'
                );
            END
        """)

    with pytest.raises(sqlite3.IntegrityError):

        if entity == "ioc":

            add_ioc(db, ioc_data)

        else:

            add_rule(db, rule_data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0] == 0

        assert conn.execute(
            "SELECT COUNT(*) FROM rules"
        ).fetchone()[0] == 0



from copy import deepcopy
from datetime import datetime, timedelta, timezone

from threat_intelligence.ioc_manager import (
    approve_ioc,
    enable_ioc
)

from threat_intelligence.rule_manager import (
    approve_rule,
    enable_rule
)

from threat_intelligence.validator import DuplicateError

from threat_intelligence.version_manager import (
    rollback_ioc,
    rollback_rule
)


@pytest.fixture(params=["ioc", "rule"])
def rollback_case(request, ioc_data, rule_data):

    if request.param == "ioc":

        return (
            ioc_data,
            add_ioc,
            update_ioc,
            rollback_ioc,
            get_ioc_history,
            approve_ioc,
            enable_ioc,
            lambda item: item.id
        )

    return (
        rule_data,
        add_rule,
        update_rule,
        rollback_rule,
        get_rule_history,
        approve_rule,
        enable_rule,
        lambda item: item.rule.rule_id
    )


def test_rollback_creates_new_version(db, rollback_case):

    data, add, update, rollback, history, _, _, get_id = rollback_case

    first = add(db, data)

    entity_id = get_id(first)

    second = update(
        db,
        entity_id,
        {**data, "confidence": 0.95},
        expected_version=1
    )

    restored = rollback(
        db,
        entity_id,
        1,
        expected_version=2
    )

    assert restored.version == 3
    assert restored.confidence == first.confidence
    assert get_id(restored) == entity_id
    assert restored.created_at == first.created_at
    assert restored.validity_status == "pending"

    assert history(db, entity_id) == [
        first,
        second,
        restored
    ]


def test_rollback_does_not_reactivate(db, rollback_case):

    data, add, update, rollback, history, approve, enable, get_id = rollback_case

    first = add(db, data)

    entity_id = get_id(first)

    approve(
        db,
        entity_id,
        expected_version=1
    )

    active = enable(
        db,
        entity_id,
        expected_version=2
    )

    update(
        db,
        entity_id,
        data,
        expected_version=3
    )

    restored = rollback(
        db,
        entity_id,
        3,
        expected_version=4
    )

    assert active.version == 3
    assert restored.version == 5
    assert restored.validity_status == "pending"

    if hasattr(restored, "rule"):

        assert restored.rule.enabled is False

    else:

        assert restored.enabled is False


@pytest.mark.parametrize("target", [0, 2, 3])
def test_invalid_rollback_target(db, rollback_case, target):

    data, add, update, rollback, history, _, _, get_id = rollback_case

    first = add(db, data)

    entity_id = get_id(first)

    update(
        db,
        entity_id,
        data,
        expected_version=1
    )

    with pytest.raises(ValueError, match="older version"):

        rollback(
            db,
            entity_id,
            target,
            expected_version=2
        )

    assert len(history(db, entity_id)) == 2


def test_rollback_missing_version(db, rollback_case):

    data, add, update, rollback, history, _, _, get_id = rollback_case

    first = add(db, data)

    entity_id = get_id(first)

    update(
        db,
        entity_id,
        data,
        expected_version=1
    )

    with pytest.raises(ValueError, match="version not found"):

        rollback(
            db,
            "MISSING-ID",
            1,
            expected_version=2
        )


def test_rollback_stale_version(db, rollback_case):

    data, add, update, rollback, history, _, _, get_id = rollback_case

    first = add(db, data)

    entity_id = get_id(first)

    update(
        db,
        entity_id,
        data,
        expected_version=1
    )

    update(
        db,
        entity_id,
        data,
        expected_version=2
    )

    with pytest.raises(ValueError, match="version conflict"):

        rollback(
            db,
            entity_id,
            1,
            expected_version=2
        )

    assert len(history(db, entity_id)) == 3


def test_rollback_expired_snapshot(
    db,
    rollback_case,
    monkeypatch
):

    data, add, update, rollback, history, _, _, get_id = rollback_case

    expires = (
        datetime.now(timezone.utc)
        + timedelta(days=1)
    )

    first = add(
        db,
        {**data, "expires_at": expires}
    )

    entity_id = get_id(first)

    update(
        db,
        entity_id,
        data,
        expected_version=1
    )

    monkeypatch.setattr(
        "threat_intelligence.validator.utc_now",
        lambda: expires + timedelta(seconds=1)
    )

    with pytest.raises(ValueError, match="expired"):

        rollback(
            db,
            entity_id,
            1,
            expected_version=2
        )

    assert len(history(db, entity_id)) == 2


def test_ioc_rollback_duplicate(db, ioc_data):

    first = add_ioc(db, ioc_data)

    second = update_ioc(
        db,
        first.id,
        {**ioc_data, "value": "192.0.2.20"},
        expected_version=1
    )

    add_ioc(db, ioc_data)

    with pytest.raises(DuplicateError):

        rollback_ioc(
            db,
            first.id,
            1,
            expected_version=2
        )

    assert get_ioc_history(db, first.id) == [
        first,
        second
    ]


def test_rule_rollback_duplicate(db, rule_data):

    first = add_rule(db, rule_data)

    changed = deepcopy(rule_data)

    changed["rule"]["detection"]["conditions"]["download_tool"] = [
        "curl"
    ]

    second = update_rule(
        db,
        first.rule.rule_id,
        changed,
        expected_version=1
    )

    other = deepcopy(rule_data)

    other["rule"]["rule_id"] = "PROC-003"

    add_rule(db, other)

    with pytest.raises(DuplicateError):

        rollback_rule(
            db,
            first.rule.rule_id,
            1,
            expected_version=2
        )

    assert get_rule_history(
        db,
        first.rule.rule_id
    ) == [
        first,
        second
    ]
