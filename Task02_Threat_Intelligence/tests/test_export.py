
import json

from datetime import datetime, timedelta, timezone

import pytest

from threat_intelligence.database import Database

from threat_intelligence.ioc_manager import (
    add_ioc,
    approve_ioc,
    enable_ioc,
    disable_ioc,
    delete_ioc,
    update_ioc
)

from threat_intelligence.rule_manager import (
    add_rule,
    approve_rule,
    enable_rule,
    disable_rule,
    delete_rule,
    update_rule
)

from threat_intelligence.integration import (
    get_active_iocs,
    get_active_rules,
    get_knowledge_base,
    export_knowledge_base
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "export.db"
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
        "source": "Test Source",
        "confidence": 0.85
    }


def activate_ioc(db, data):

    item = add_ioc(db, data)

    approve_ioc(
        db,
        item.id,
        expected_version=1
    )

    return enable_ioc(
        db,
        item.id,
        expected_version=2
    )


def activate_rule(db, data):

    item = add_rule(db, data)

    rule_id = item.rule.rule_id

    approve_rule(
        db,
        rule_id,
        expected_version=1
    )

    return enable_rule(
        db,
        rule_id,
        expected_version=2
    )


def test_empty_knowledge_base(db):

    payload = get_knowledge_base(db)

    assert payload["schema_version"] == 1
    assert payload["iocs"] == []
    assert payload["rules"] == []
    assert payload["rule_metadata"] == {}


def test_only_active_iocs(db, ioc_data):

    item = add_ioc(db, ioc_data)

    assert get_active_iocs(db) == []

    approve_ioc(
        db,
        item.id,
        expected_version=1
    )

    assert get_active_iocs(db) == []

    active = enable_ioc(
        db,
        item.id,
        expected_version=2
    )

    assert get_active_iocs(db) == [
        active.model_dump(mode="json")
    ]

    disable_ioc(
        db,
        item.id,
        expected_version=3
    )

    assert get_active_iocs(db) == []

    delete_ioc(
        db,
        item.id,
        expected_version=4
    )

    assert get_active_iocs(db) == []


def test_only_active_rules(db, rule_data):

    item = add_rule(db, rule_data)

    rule_id = item.rule.rule_id

    assert get_active_rules(db) == []

    approve_rule(
        db,
        rule_id,
        expected_version=1
    )

    assert get_active_rules(db) == []

    active = enable_rule(
        db,
        rule_id,
        expected_version=2
    )

    assert get_active_rules(db) == [
        active.export_rule()
    ]

    disable_rule(
        db,
        rule_id,
        expected_version=3
    )

    assert get_active_rules(db) == []

    delete_rule(
        db,
        rule_id,
        expected_version=4
    )

    assert get_active_rules(db) == []


def test_expired_ioc_not_exported(
    db,
    ioc_data,
    monkeypatch
):

    expires = (
        datetime.now(timezone.utc)
        + timedelta(days=1)
    )

    activate_ioc(
        db,
        {**ioc_data, "expires_at": expires}
    )

    monkeypatch.setattr(
        "threat_intelligence.integration.utc_now",
        lambda: expires + timedelta(seconds=1)
    )

    assert get_active_iocs(db) == []


def test_expired_rule_not_exported(
    db,
    rule_data,
    monkeypatch
):

    expires = (
        datetime.now(timezone.utc)
        + timedelta(days=1)
    )

    activate_rule(
        db,
        {**rule_data, "expires_at": expires}
    )

    monkeypatch.setattr(
        "threat_intelligence.integration.utc_now",
        lambda: expires + timedelta(seconds=1)
    )

    assert get_active_rules(db) == []


def test_filters(db, ioc_data, rule_data):

    activate_ioc(db, ioc_data)

    activate_ioc(
        db,
        {
            **ioc_data,
            "type": "domain",
            "category": "malicious_domain",
            "value": "example.test"
        }
    )

    activate_rule(db, rule_data)

    assert len(
        get_active_iocs(db, "ip")
    ) == 1

    assert len(
        get_active_iocs(db, "domain")
    ) == 1

    assert len(
        get_active_rules(db, "process")
    ) == 1

    assert get_active_rules(
        db,
        "network"
    ) == []

    with pytest.raises(ValueError):

        get_active_iocs(db, "unknown")

    with pytest.raises(ValueError):

        get_active_rules(db, "unknown")


def test_update_requires_reapproval(
    db,
    ioc_data,
    rule_data
):

    ioc = activate_ioc(db, ioc_data)

    rule = activate_rule(db, rule_data)

    update_ioc(
        db,
        ioc.id,
        ioc_data,
        expected_version=3
    )

    update_rule(
        db,
        rule.rule.rule_id,
        rule_data,
        expected_version=3
    )

    assert get_active_iocs(db) == []

    assert get_active_rules(db) == []


def test_knowledge_base_preserves_metadata(
    db,
    ioc_data,
    rule_data
):

    ioc = activate_ioc(db, ioc_data)

    rule = activate_rule(db, rule_data)

    payload = get_knowledge_base(db)

    assert payload["iocs"] == [
        ioc.model_dump(mode="json")
    ]

    assert payload["rules"] == [
        rule.export_rule()
    ]

    assert payload["rule_metadata"][
        rule.rule.rule_id
    ]["version"] == 3

    assert payload["rule_metadata"][
        rule.rule.rule_id
    ]["confidence"] == 0.85


def test_export_json(
    db,
    tmp_path,
    ioc_data
):

    ioc = activate_ioc(db, ioc_data)

    path = export_knowledge_base(
        db,
        tmp_path / "knowledge.json"
    )

    payload = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert payload["iocs"] == [
        ioc.model_dump(mode="json")
    ]


def test_export_does_not_overwrite(
    db,
    tmp_path
):

    path = tmp_path / "knowledge.json"

    path.write_text(
        "original",
        encoding="utf-8"
    )

    with pytest.raises(FileExistsError):

        export_knowledge_base(db, path)

    assert path.read_text(
        encoding="utf-8"
    ) == "original"


def test_revalidate_stored_ioc(
    db,
    ioc_data
):

    item = activate_ioc(db, ioc_data)

    with db.connection() as conn:

        conn.execute(
            "UPDATE iocs SET value = ? WHERE id = ?",
            ("not-an-ip", item.id)
        )

    with pytest.raises(ValueError):

        get_knowledge_base(db)


def test_revalidate_stored_rule(
    db,
    rule_data
):

    managed = activate_rule(
        db,
        rule_data
    )

    rule = managed.rule.model_dump(
        mode="json"
    )

    rule["detection"]["conditions"]["download_tool"] = [
        "unknown"
    ]

    with db.connection() as conn:

        conn.execute(
            "UPDATE rules SET rule_json = ? WHERE rule_id = ?",
            (
                json.dumps(rule),
                managed.rule.rule_id
            )
        )

    with pytest.raises(ValueError):

        get_knowledge_base(db)
