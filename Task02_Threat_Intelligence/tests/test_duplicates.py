
import json

import pytest

from threat_intelligence.database import Database
from threat_intelligence.schemas import utc_now

from threat_intelligence.validator import (
    DuplicateError,
    validate_ioc,
    validate_rule,
    ensure_unique_ioc,
    ensure_unique_rule
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "duplicates.db"
    )

    database.initialize()

    return database


def make_ioc(ioc_type, category, value):

    return validate_ioc({
        "type": ioc_type,
        "category": category,
        "value": value,
        "source": "Test Source",
        "confidence": 0.85
    })


def store_ioc(
    conn,
    ioc_type,
    category,
    value
):

    now = utc_now().isoformat()

    conn.execute("""
        INSERT INTO iocs (
            id, type, category, value, source,
            confidence, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "IOC-OLD",
        ioc_type,
        category,
        value,
        "Test Source",
        0.85,
        now,
        now
    ))


@pytest.mark.parametrize(
    "ioc_type,category,old_value,new_value",
    [
        (
            "domain",
            "malicious_domain",
            "EXAMPLE.COM.",
            "example.com"
        ),
        (
            "ip",
            "malicious_ip",
            "2001:0DB8:0:0::1",
            "2001:db8::1"
        ),
        (
            "file_hash",
            "malicious_process",
            "A" * 64,
            "a" * 64
        ),
        (
            "ip",
            "malicious_ip",
            "192.0.2.10",
            "192.0.2.10"
        ),
    ]
)
def test_duplicate_ioc(
    db,
    ioc_type,
    category,
    old_value,
    new_value
):

    ioc = make_ioc(
        ioc_type,
        category,
        new_value
    )

    with db.connection() as conn:

        store_ioc(
            conn,
            ioc_type,
            category,
            old_value
        )

        with pytest.raises(DuplicateError):

            ensure_unique_ioc(conn, ioc)


def test_different_ioc(db):

    ioc = make_ioc(
        "ip",
        "malicious_ip",
        "192.0.2.20"
    )

    with db.connection() as conn:

        store_ioc(
            conn,
            "ip",
            "malicious_ip",
            "192.0.2.10"
        )

        ensure_unique_ioc(conn, ioc)


def test_duplicate_ioc_id(db):

    ioc = make_ioc(
        "ip",
        "malicious_ip",
        "192.0.2.20"
    )

    ioc.id = "IOC-OLD"

    with db.connection() as conn:

        store_ioc(
            conn,
            "ip",
            "malicious_ip",
            "192.0.2.10"
        )

        with pytest.raises(
            DuplicateError,
            match="ID"
        ):

            ensure_unique_ioc(conn, ioc)


def test_invalid_existing_ioc(db):

    ioc = make_ioc(
        "ip",
        "malicious_ip",
        "192.0.2.20"
    )

    with db.connection() as conn:

        store_ioc(
            conn,
            "ip",
            "malicious_ip",
            "999.1.2.3"
        )

        with pytest.raises(
            ValueError,
            match="requires review"
        ):

            ensure_unique_ioc(conn, ioc)


def make_rule(
    rule_id="PROC-002",
    tools=None,
    shells=None
):

    return validate_rule({
        "rule": {
            "rule_id": rule_id,
            "rule_name": "Test Detection Rule",
            "threat_category": "process_execution",
            "description": "Test rule conditions.",
            "severity": "high",
            "enabled": False,

            "detection": {
                "type": "command_pattern",

                "conditions": {
                    "download_tool": tools or [
                        "curl", "wget"
                    ],
                    "pipe_operator": "|",
                    "shell_interpreter": shells or [
                        "sh", "bash"
                    ]
                }
            },

            "response": {
                "action": "investigate"
            }
        },

        "module": "process",
        "source": "Test Source",
        "confidence": 0.85
    })


def store_rule(conn, managed):

    now = utc_now().isoformat()

    conn.execute("""
        INSERT INTO rules (
            rule_id, module, rule_json, source,
            confidence, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        managed.rule.rule_id,
        managed.module.value,
        managed.rule.model_dump_json(),
        managed.source,
        managed.confidence,
        now,
        now
    ))


def test_duplicate_rule_id(db):

    with db.connection() as conn:

        store_rule(
            conn,
            make_rule()
        )

        candidate = make_rule(
            tools=["curl"]
        )

        with pytest.raises(
            DuplicateError,
            match="ID"
        ):

            ensure_unique_rule(conn, candidate)


def test_duplicate_rule_logic(db):

    with db.connection() as conn:

        store_rule(
            conn,
            make_rule()
        )

        candidate = make_rule(
            "PROC-003",
            tools=["wget", "curl"],
            shells=["bash", "sh"]
        )

        with pytest.raises(
            DuplicateError,
            match="detection"
        ):

            ensure_unique_rule(conn, candidate)


def test_different_rule_logic(db):

    with db.connection() as conn:

        store_rule(
            conn,
            make_rule()
        )

        candidate = make_rule(
            "PROC-003",
            tools=["curl"]
        )

        ensure_unique_rule(conn, candidate)


def test_invalid_existing_rule(db):

    now = utc_now().isoformat()

    with db.connection() as conn:

        conn.execute("""
            INSERT INTO rules (
                rule_id, module, rule_json, source,
                confidence, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            "BAD-RULE",
            "process",

            json.dumps({
                "rule_id": "BAD-RULE",
                "enabled": False
            }),

            "Test Source",
            0.85,
            now,
            now
        ))

        with pytest.raises(
            ValueError,
            match="requires review"
        ):

            ensure_unique_rule(
                conn,
                make_rule()
            )
