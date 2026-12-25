
import sqlite3

import pytest

from threat_intelligence.database import Database


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "test_database.db"
    )

    database.initialize()

    return database


def test_database_created(db):

    assert db.db_path.exists()


def test_required_tables(db):

    expected_tables = {
        "iocs",
        "rules",
        "ioc_versions",
        "rule_versions",
        "audit_logs"
    }

    assert set(db.get_tables()) == expected_tables


def test_foreign_keys_enabled(db):

    with db.connection() as conn:

        result = conn.execute(
            "PRAGMA foreign_keys"
        ).fetchone()

        assert result[0] == 1


def test_reinitialization(db):

    db.initialize()

    assert len(db.get_tables()) == 5


def insert_test_ioc(
    conn,
    ioc_id="IOC-TEST-001",
    confidence=0.85
):

    conn.execute("""
        INSERT INTO iocs (
            id,
            type,
            category,
            value,
            source,
            confidence,
            created_at,
            updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ioc_id,
        "ip",
        "malicious_ip",
        "192.0.2.10",
        "Test Source",
        confidence,
        "2026-12-14T00:00:00Z",
        "2026-12-14T00:00:00Z"
    ))


def test_persistent_storage(db):

    with db.connection() as conn:

        insert_test_ioc(conn)

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM iocs WHERE id = ?",
            ("IOC-TEST-001",)
        ).fetchone()

        assert row["confidence"] == 0.85
        assert row["version"] == 1
        assert row["enabled"] == 0


def test_invalid_confidence(db):

    with pytest.raises(sqlite3.IntegrityError):

        with db.connection() as conn:

            insert_test_ioc(
                conn,
                confidence=1.5
            )


def test_duplicate_ioc(db):

    with db.connection() as conn:

        insert_test_ioc(conn)

    with pytest.raises(sqlite3.IntegrityError):

        with db.connection() as conn:

            insert_test_ioc(
                conn,
                ioc_id="IOC-TEST-002"
            )


def test_transaction_rollback(db):

    with pytest.raises(RuntimeError):

        with db.connection() as conn:

            insert_test_ioc(conn)

            raise RuntimeError("Simulated failure")

    with db.connection() as conn:

        count = conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0]

        assert count == 0


def test_invalid_foreign_key(db):

    with pytest.raises(sqlite3.IntegrityError):

        with db.connection() as conn:

            conn.execute("""
                INSERT INTO ioc_versions (
                    ioc_id,
                    version,
                    snapshot,
                    recorded_at
                )
                VALUES (?, ?, ?, ?)
            """, (
                "NON-EXISTENT-IOC",
                1,
                "{}",
                "2026-12-14T00:00:00Z"
            ))



import json


def insert_rule(
    conn,
    payload,
    enabled=0,
    status="pending"
):

    conn.execute("""
        INSERT INTO rules (
            rule_id,
            module,
            rule_json,
            source,
            confidence,
            enabled,
            validity_status,
            created_at,
            updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "QA-RULE-001",
        "process",
        payload,
        "Test Source",
        0.85,
        enabled,
        status,
        "2026-12-14T00:00:00Z",
        "2026-12-14T00:00:00Z"
    ))


@pytest.mark.parametrize("payload", [
    '{"rule_id":"QA-RULE-001","enabled":true}',
    '{"rule_id":"QA-RULE-001"}',
    '{"rule_id":"QA-RULE-001","enabled":0}',
    '{"rule_id":"OTHER-ID","enabled":false}',
    '[]',
    'not-json',
])
def test_inconsistent_rule_insert(db, payload):

    with pytest.raises(sqlite3.IntegrityError):

        with db.connection() as conn:

            insert_rule(conn, payload)


def test_rule_roundtrip(db):

    payload = {
        "rule_id": "QA-RULE-001",
        "enabled": False
    }

    with db.connection() as conn:

        insert_rule(
            conn,
            json.dumps(payload)
        )

    with db.connection() as conn:

        row = conn.execute(
            "SELECT * FROM rules"
        ).fetchone()

        assert json.loads(row["rule_json"]) == payload

        assert row["enabled"] == 0


def test_reject_inconsistent_update(db):

    with db.connection() as conn:

        insert_rule(
            conn,
            '{"rule_id":"QA-RULE-001","enabled":false}'
        )

    with pytest.raises(sqlite3.IntegrityError):

        with db.connection() as conn:

            conn.execute("""
                UPDATE rules
                SET enabled = 1,
                    validity_status = 'valid'
            """)


def test_synchronized_update(db):

    with db.connection() as conn:

        insert_rule(
            conn,
            '{"rule_id":"QA-RULE-001","enabled":false}'
        )

        conn.execute("""
            UPDATE rules
            SET enabled = 1,
                validity_status = 'valid',
                rule_json = json_set(
                    rule_json,
                    '$.enabled',
                    json('true')
                )
        """)

        row = conn.execute(
            "SELECT * FROM rules"
        ).fetchone()

        assert row["enabled"] == 1

        assert json.loads(
            row["rule_json"]
        )["enabled"] is True


def test_existing_inconsistent_rule_detected(db):

    with db.connection() as conn:

        conn.execute(
            "DROP TRIGGER rules_guard_insert"
        )

        insert_rule(
            conn,
            '{"rule_id":"QA-RULE-001","enabled":true}'
        )

    with pytest.raises(
        ValueError,
        match="Inconsistent existing rule"
    ):

        db.initialize()

