
from datetime import timedelta
import json

import pytest

from threat_intelligence.database import Database
from threat_intelligence.rule_manager import add_rule

from threat_intelligence.schemas import (
    ManagedRule,
    utc_now
)

from threat_intelligence.validator import DuplicateError


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "rule_manager.db"
    )

    database.initialize()

    return database


@pytest.fixture
def data():

    return {
        "rule": {
            "rule_id": "PROC-002",
            "rule_name": "Downloader Piped to Shell",
            "threat_category": "process_execution",
            "description": "Detect suspicious command patterns.",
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


def test_add_rule_persistent(db, data):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    managed = add_rule(db, data)

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?",
            (managed.rule.rule_id,)
        ).fetchone()

    original = json.loads(row["rule_json"])

    assert original == {
        **data["rule"],
        "enabled": False
    }

    assert row["enabled"] == 0

    assert row["validity_status"] == "pending"

    fields = dict(row)

    fields.pop("rule_id")

    fields.pop("enabled")

    fields["rule"] = json.loads(
        fields.pop("rule_json")
    )

    assert (
        ManagedRule.model_validate(fields)
        == managed
    )


@pytest.mark.parametrize(
    "new_id",
    ["PROC-002", "PROC-003"]
)
def test_duplicate_rule_rejected(
    db,
    data,
    new_id
):

    add_rule(db, data)

    data["rule"]["rule_id"] = new_id

    with pytest.raises(DuplicateError):

        add_rule(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM rules"
        ).fetchone()[0] == 1


def test_invalid_rule_not_stored(db, data):

    data["rule"]["detection"]["type"] = "unknown"

    with pytest.raises(ValueError):

        add_rule(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM rules"
        ).fetchone()[0] == 0


def test_forced_validity_not_stored(db, data):

    data["validity_status"] = "valid"

    with pytest.raises(ValueError):

        add_rule(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM rules"
        ).fetchone()[0] == 0


def test_expired_rule_not_stored(db, data):

    data["expires_at"] = (
        utc_now() - timedelta(days=1)
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        add_rule(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM rules"
        ).fetchone()[0] == 0



from threat_intelligence.rule_manager import (
    get_rule,
    list_rules
)


def test_get_rule(db, data):

    saved = add_rule(db, data)

    assert get_rule(
        db,
        saved.rule.rule_id
    ) == saved


def test_missing_rule(db):

    assert get_rule(
        db,
        "MISSING-ID"
    ) is None


def test_list_empty_rules(db):

    assert list_rules(db) == []


def test_list_all_rules(db, data):

    first = add_rule(db, data)

    data["rule"]["rule_id"] = "PROC-003"

    data["rule"]["detection"]["conditions"][
        "download_tool"
    ] = ["curl"]

    second = add_rule(db, data)

    assert list_rules(db) == [
        first,
        second
    ]


def test_filter_rules(db, data):

    saved = add_rule(db, data)

    assert list_rules(
        db,
        "process"
    ) == [saved]

    assert list_rules(
        db,
        "network"
    ) == []


def test_invalid_module_filter(db):

    with pytest.raises(ValueError):

        list_rules(db, "unknown")




from threat_intelligence.rule_manager import update_rule


def test_update_rule_history(db, data):

    original = add_rule(db, data)

    data["confidence"] = 0.95

    changed = update_rule(
        db,
        "PROC-002",
        data,
        expected_version=1
    )

    data["confidence"] = 0.90

    latest = update_rule(
        db,
        "PROC-002",
        data,
        expected_version=2
    )

    assert (
        changed.rule.rule_id
        == original.rule.rule_id
    )

    assert changed.created_at == original.created_at
    assert changed.version == 2
    assert changed.rule.enabled is False
    assert changed.validity_status == "pending"

    assert get_rule(db, "PROC-002") == latest

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT snapshot
            FROM rule_versions
            WHERE rule_id = ?
            ORDER BY version
        """, ("PROC-002",)).fetchall()

    assert [
        ManagedRule.model_validate_json(
            row["snapshot"]
        )
        for row in rows
    ] == [
        original,
        changed,
        latest
    ]


def test_update_rule_duplicate(db, data):

    original = add_rule(db, data)

    data["rule"]["rule_id"] = "PROC-003"

    data["rule"]["detection"]["conditions"][
        "download_tool"
    ] = ["curl"]

    add_rule(db, data)

    data["rule"]["rule_id"] = "PROC-002"

    with pytest.raises(DuplicateError):

        update_rule(
            db,
            "PROC-002",
            data,
            expected_version=1
        )

    assert get_rule(db, "PROC-002") == original


def test_update_rule_invalid(db, data):

    original = add_rule(db, data)

    data["rule"]["detection"]["type"] = "unknown"

    with pytest.raises(ValueError):

        update_rule(
            db,
            "PROC-002",
            data,
            expected_version=1
        )

    assert get_rule(db, "PROC-002") == original


def test_update_rule_missing(db, data):

    with pytest.raises(
        ValueError,
        match="not found"
    ):

        update_rule(
            db,
            "PROC-002",
            data,
            expected_version=1
        )


def test_update_rule_id_change(db, data):

    original = add_rule(db, data)

    data["rule"]["rule_id"] = "PROC-003"

    with pytest.raises(
        ValueError,
        match="ID cannot be changed"
    ):

        update_rule(
            db,
            "PROC-002",
            data,
            expected_version=1
        )

    assert get_rule(db, "PROC-002") == original


def test_update_rule_stale_version(db, data):

    add_rule(db, data)

    latest = update_rule(
        db,
        "PROC-002",
        data,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        update_rule(
            db,
            "PROC-002",
            data,
            expected_version=1
        )

    assert get_rule(db, "PROC-002") == latest



from threat_intelligence.rule_manager import (
    approve_rule,
    enable_rule,
    disable_rule
)


def test_rule_lifecycle(db, data):

    saved = add_rule(db, data)

    approved = approve_rule(
        db,
        saved.rule.rule_id,
        expected_version=1
    )

    assert approved.validity_status == "valid"
    assert approved.rule.enabled is False

    active = enable_rule(
        db,
        saved.rule.rule_id,
        expected_version=2
    )

    assert active.export_rule()["enabled"] is True

    disabled = disable_rule(
        db,
        saved.rule.rule_id,
        expected_version=3
    )

    assert disabled.rule.enabled is False
    assert disabled.version == 4

    assert get_rule(
        db,
        saved.rule.rule_id
    ) == disabled

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM rules"
        ).fetchone()

        assert row["enabled"] == 0

        assert json.loads(
            row["rule_json"]
        )["enabled"] is False

        rows = conn.execute("""
            SELECT version
            FROM rule_versions
            ORDER BY version
        """).fetchall()

    assert [
        row["version"] for row in rows
    ] == [1, 2, 3, 4]


def test_rule_pending_activation_rejected(db, data):

    saved = add_rule(db, data)

    with pytest.raises(
        ValueError,
        match="approved"
    ):

        enable_rule(
            db,
            saved.rule.rule_id,
            expected_version=1
        )

    assert get_rule(
        db,
        saved.rule.rule_id
    ) == saved


def test_rule_expired_approval_rejected(
    db,
    data,
    monkeypatch
):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    saved = add_rule(db, data)

    monkeypatch.setattr(
        "threat_intelligence.lifecycle.utc_now",
        lambda: saved.expires_at
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        approve_rule(
            db,
            saved.rule.rule_id,
            expected_version=1
        )


def test_rule_expired_activation_and_disable(
    db,
    data,
    monkeypatch
):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    saved = add_rule(db, data)

    approve_rule(
        db,
        saved.rule.rule_id,
        expected_version=1
    )

    enable_rule(
        db,
        saved.rule.rule_id,
        expected_version=2
    )

    monkeypatch.setattr(
        "threat_intelligence.lifecycle.utc_now",
        lambda: saved.expires_at
    )

    disabled = disable_rule(
        db,
        saved.rule.rule_id,
        expected_version=3
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        enable_rule(
            db,
            saved.rule.rule_id,
            expected_version=4
        )

    assert get_rule(
        db,
        saved.rule.rule_id
    ) == disabled


def test_rule_lifecycle_stale_version(db, data):

    saved = add_rule(db, data)

    approved = approve_rule(
        db,
        saved.rule.rule_id,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        enable_rule(
            db,
            saved.rule.rule_id,
            expected_version=1
        )

    assert get_rule(
        db,
        saved.rule.rule_id
    ) == approved


def test_rule_disable_noop(db, data):

    saved = add_rule(db, data)

    assert disable_rule(
        db,
        saved.rule.rule_id,
        expected_version=1
    ) == saved



from threat_intelligence.rule_manager import delete_rule


def test_delete_active_rule(db, data):

    saved = add_rule(db, data)

    rid = saved.rule.rule_id

    approved = approve_rule(
        db,
        rid,
        expected_version=1
    )

    active = enable_rule(
        db,
        rid,
        expected_version=approved.version
    )

    retired = delete_rule(
        db,
        rid,
        expected_version=active.version
    )

    assert retired.rule.rule_id == rid
    assert retired.rule.enabled is False
    assert retired.validity_status == "invalid"
    assert retired.version == 4

    assert get_rule(db, rid) == retired

    with pytest.raises(ValueError):

        retired.export_rule()

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?",
            (rid,)
        ).fetchone()

        assert row["enabled"] == 0

        assert json.loads(
            row["rule_json"]
        )["enabled"] is False

        rows = conn.execute("""
            SELECT snapshot
            FROM rule_versions
            WHERE rule_id = ?
            ORDER BY version
        """, (rid,)).fetchall()

    assert [
        ManagedRule.model_validate_json(
            row["snapshot"]
        )

        for row in rows
    ] == [
        saved,
        approved,
        active,
        retired
    ]


def test_retired_rule_cannot_activate_or_approve(
    db,
    data
):

    saved = add_rule(db, data)

    rid = saved.rule.rule_id

    retired = delete_rule(
        db,
        rid,
        expected_version=1
    )

    with pytest.raises(ValueError):

        enable_rule(
            db,
            rid,
            expected_version=retired.version
        )

    with pytest.raises(ValueError):

        approve_rule(
            db,
            rid,
            expected_version=retired.version
        )

    assert get_rule(db, rid) == retired


def test_delete_rule_noop(db, data):

    saved = add_rule(db, data)

    rid = saved.rule.rule_id

    retired = delete_rule(
        db,
        rid,
        expected_version=1
    )

    assert delete_rule(
        db,
        rid,
        expected_version=2
    ) == retired


def test_delete_rule_missing(db):

    with pytest.raises(
        ValueError,
        match="not found"
    ):

        delete_rule(
            db,
            "MISSING-ID",
            expected_version=1
        )


def test_delete_rule_stale_version(db, data):

    saved = add_rule(db, data)

    rid = saved.rule.rule_id

    approved = approve_rule(
        db,
        rid,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        delete_rule(
            db,
            rid,
            expected_version=1
        )

    assert get_rule(db, rid) == approved
