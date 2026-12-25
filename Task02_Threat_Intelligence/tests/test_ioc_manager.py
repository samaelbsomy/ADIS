
from datetime import timedelta

import pytest

from threat_intelligence.database import Database
from threat_intelligence.ioc_manager import add_ioc
from threat_intelligence.schemas import IOC, utc_now
from threat_intelligence.validator import DuplicateError


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "ioc_manager.db"
    )

    database.initialize()

    return database


@pytest.fixture
def data():

    return {
        "type": "domain",
        "category": "malicious_domain",
        "value": "EXAMPLE.COM.",
        "source": "Test Source",
        "confidence": 0.85
    }


def test_add_ioc_persistent(db, data):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    ioc = add_ioc(db, data)

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM iocs WHERE id = ?",
            (ioc.id,)
        ).fetchone()

    assert IOC.model_validate(dict(row)) == ioc
    assert row["value"] == "example.com"
    assert row["enabled"] == 0
    assert row["validity_status"] == "pending"


def test_duplicate_ioc_rejected(db, data):

    add_ioc(db, data)

    data["value"] = "example.com"

    with pytest.raises(DuplicateError):

        add_ioc(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0] == 1


@pytest.mark.parametrize("change", [
    {"value": "https://example.com"},
    {"enabled": True},
    {"confidence": 2},
])
def test_invalid_ioc_not_stored(
    db,
    data,
    change
):

    data.update(change)

    with pytest.raises(ValueError):

        add_ioc(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0] == 0


def test_expired_ioc_not_stored(db, data):

    data["expires_at"] = (
        utc_now() - timedelta(days=1)
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        add_ioc(db, data)

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0] == 0



from threat_intelligence.ioc_manager import (
    get_ioc,
    list_iocs
)


def test_get_ioc(db, data):

    saved = add_ioc(db, data)

    assert get_ioc(db, saved.id) == saved


def test_missing_ioc(db):

    assert get_ioc(
        db,
        "MISSING-ID"
    ) is None


def test_list_empty_iocs(db):

    assert list_iocs(db) == []


def test_list_all_iocs(db, data):

    first = add_ioc(db, data)

    second = add_ioc(
        db,
        {
            **data,
            "value": "example.org"
        }
    )

    assert {
        ioc.id for ioc in list_iocs(db)
    } == {
        first.id,
        second.id
    }


def test_filter_iocs(db, data):

    domain = add_ioc(db, data)

    ip = add_ioc(db, {
        **data,
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.20"
    })

    assert list_iocs(
        db,
        "domain"
    ) == [domain]

    assert list_iocs(
        db,
        "ip"
    ) == [ip]


def test_invalid_ioc_filter(db):

    with pytest.raises(ValueError):

        list_iocs(db, "unknown")



import sqlite3

from threat_intelligence.ioc_manager import update_ioc


def test_update_ioc_history(db, data):

    original = add_ioc(db, data)

    changed = update_ioc(
        db,
        original.id,
        {**data, "confidence": 0.95},
        expected_version=1
    )

    latest = update_ioc(
        db,
        original.id,
        {**data, "confidence": 0.90},
        expected_version=2
    )

    assert changed.id == original.id
    assert changed.created_at == original.created_at
    assert changed.version == 2
    assert changed.enabled is False
    assert changed.validity_status == "pending"

    assert get_ioc(db, original.id) == latest

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT snapshot
            FROM ioc_versions
            WHERE ioc_id = ?
            ORDER BY version
        """, (original.id,)).fetchall()

    assert [
        IOC.model_validate_json(row["snapshot"])
        for row in rows
    ] == [
        original,
        changed,
        latest
    ]


def test_update_ioc_duplicate(db, data):

    original = add_ioc(db, data)

    add_ioc(
        db,
        {**data, "value": "example.org"}
    )

    with pytest.raises(DuplicateError):

        update_ioc(
            db,
            original.id,
            {**data, "value": "example.org"},
            expected_version=1
        )

    assert get_ioc(db, original.id) == original

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM ioc_versions"
        ).fetchone()[0] == 2


def test_update_ioc_invalid(db, data):

    original = add_ioc(db, data)

    with pytest.raises(ValueError):

        update_ioc(
            db,
            original.id,
            {
                **data,
                "value": "https://example.com"
            },
            expected_version=1
        )

    assert get_ioc(db, original.id) == original


def test_update_ioc_missing(db, data):

    with pytest.raises(
        ValueError,
        match="not found"
    ):

        update_ioc(
            db,
            "MISSING-ID",
            data,
            expected_version=1
        )


def test_update_ioc_stale_version(db, data):

    original = add_ioc(db, data)

    latest = update_ioc(
        db,
        original.id,
        data,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        update_ioc(
            db,
            original.id,
            data,
            expected_version=1
        )

    assert get_ioc(db, original.id) == latest


def test_update_ioc_rollback_on_history_failure(
    db,
    data
):

    original = add_ioc(db, data)

    with db.connection() as conn:

        conn.execute("""
            CREATE TRIGGER reject_new_ioc_history
            BEFORE INSERT ON ioc_versions
            WHEN NEW.version = 2
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated error'
                );
            END
        """)

    with pytest.raises(sqlite3.IntegrityError):

        update_ioc(
            db,
            original.id,
            data,
            expected_version=1
        )

    assert get_ioc(db, original.id) == original

    with db.connection() as conn:

        assert conn.execute(
            "SELECT COUNT(*) FROM ioc_versions"
        ).fetchone()[0] == 1



from threat_intelligence.ioc_manager import (
    approve_ioc,
    enable_ioc,
    disable_ioc
)


def test_ioc_lifecycle(db, data):

    saved = add_ioc(db, data)

    approved = approve_ioc(
        db,
        saved.id,
        expected_version=1
    )

    assert approved.validity_status == "valid"
    assert approved.enabled is False

    active = enable_ioc(
        db,
        saved.id,
        expected_version=2
    )

    assert active.enabled is True

    disabled = disable_ioc(
        db,
        saved.id,
        expected_version=3
    )

    assert disabled.enabled is False
    assert disabled.validity_status == "valid"
    assert disabled.version == 4

    assert get_ioc(db, saved.id) == disabled

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT version FROM ioc_versions
            WHERE ioc_id = ?
            ORDER BY version
        """, (saved.id,)).fetchall()

    assert [
        row["version"] for row in rows
    ] == [1, 2, 3, 4]


def test_ioc_pending_activation_rejected(db, data):

    saved = add_ioc(db, data)

    with pytest.raises(
        ValueError,
        match="approved"
    ):

        enable_ioc(
            db,
            saved.id,
            expected_version=1
        )

    assert get_ioc(db, saved.id) == saved


def test_ioc_expired_approval_rejected(
    db,
    data,
    monkeypatch
):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    saved = add_ioc(db, data)

    monkeypatch.setattr(
        "threat_intelligence.lifecycle.utc_now",
        lambda: saved.expires_at
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        approve_ioc(
            db,
            saved.id,
            expected_version=1
        )

    assert get_ioc(db, saved.id) == saved


def test_ioc_expired_activation_and_disable(
    db,
    data,
    monkeypatch
):

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    saved = add_ioc(db, data)

    approve_ioc(
        db,
        saved.id,
        expected_version=1
    )

    active = enable_ioc(
        db,
        saved.id,
        expected_version=2
    )

    monkeypatch.setattr(
        "threat_intelligence.lifecycle.utc_now",
        lambda: saved.expires_at
    )

    disabled = disable_ioc(
        db,
        active.id,
        expected_version=3
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        enable_ioc(
            db,
            disabled.id,
            expected_version=4
        )

    assert get_ioc(db, saved.id) == disabled


def test_ioc_lifecycle_stale_version(db, data):

    saved = add_ioc(db, data)

    approved = approve_ioc(
        db,
        saved.id,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        enable_ioc(
            db,
            saved.id,
            expected_version=1
        )

    assert get_ioc(db, saved.id) == approved


def test_ioc_disable_noop(db, data):

    saved = add_ioc(db, data)

    assert disable_ioc(
        db,
        saved.id,
        expected_version=1
    ) == saved


from threat_intelligence.ioc_manager import delete_ioc


def test_delete_active_ioc(db, data):

    saved = add_ioc(db, data)

    approved = approve_ioc(
        db,
        saved.id,
        expected_version=1
    )

    active = enable_ioc(
        db,
        saved.id,
        expected_version=approved.version
    )

    retired = delete_ioc(
        db,
        saved.id,
        expected_version=active.version
    )

    assert retired.id == saved.id
    assert retired.enabled is False
    assert retired.validity_status == "invalid"
    assert retired.version == 4

    assert get_ioc(db, saved.id) == retired

    with db.connection() as conn:

        rows = conn.execute("""
            SELECT snapshot
            FROM ioc_versions
            WHERE ioc_id = ?
            ORDER BY version
        """, (saved.id,)).fetchall()

    assert [
        IOC.model_validate_json(row["snapshot"])
        for row in rows
    ] == [
        saved,
        approved,
        active,
        retired
    ]


def test_retired_ioc_cannot_activate_or_approve(
    db,
    data
):

    saved = add_ioc(db, data)

    retired = delete_ioc(
        db,
        saved.id,
        expected_version=1
    )

    with pytest.raises(ValueError):

        enable_ioc(
            db,
            saved.id,
            expected_version=retired.version
        )

    with pytest.raises(ValueError):

        approve_ioc(
            db,
            saved.id,
            expected_version=retired.version
        )

    assert get_ioc(db, saved.id) == retired


def test_delete_ioc_noop(db, data):

    saved = add_ioc(db, data)

    retired = delete_ioc(
        db,
        saved.id,
        expected_version=1
    )

    assert delete_ioc(
        db,
        saved.id,
        expected_version=2
    ) == retired


def test_delete_ioc_missing(db):

    with pytest.raises(
        ValueError,
        match="not found"
    ):

        delete_ioc(
            db,
            "MISSING-ID",
            expected_version=1
        )


def test_delete_ioc_stale_version(db, data):

    saved = add_ioc(db, data)

    approved = approve_ioc(
        db,
        saved.id,
        expected_version=1
    )

    with pytest.raises(
        ValueError,
        match="version conflict"
    ):

        delete_ioc(
            db,
            saved.id,
            expected_version=1
        )

    assert get_ioc(db, saved.id) == approved
