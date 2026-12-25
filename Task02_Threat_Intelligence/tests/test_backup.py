
import sqlite3

import pytest

from threat_intelligence.database import Database

from threat_intelligence.ioc_manager import (
    add_ioc,
    get_ioc,
    update_ioc
)

from threat_intelligence.version_manager import (
    get_ioc_history
)

from threat_intelligence.backup_manager import (
    create_backup,
    restore_backup,
    verify_backup
)


@pytest.fixture
def db(tmp_path):

    database = Database(
        tmp_path / "original.db"
    )

    database.initialize()

    return database


@pytest.fixture
def ioc_data():

    return {
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.10",
        "source": "Backup Test",
        "confidence": 0.85
    }


def test_create_backup(db, tmp_path):

    backup = create_backup(
        db,
        tmp_path / "backups"
    )

    assert backup.is_file()
    assert backup != db.db_path

    verify_backup(backup)

    assert (
        Database(backup).get_tables()
        == db.get_tables()
    )


def test_backup_contains_ioc_and_history(
    db,
    tmp_path,
    ioc_data
):

    first = add_ioc(db, ioc_data)

    second = update_ioc(
        db,
        first.id,
        {**ioc_data, "confidence": 0.95},
        expected_version=1
    )

    backup = create_backup(
        db,
        tmp_path / "backups"
    )

    copied_db = Database(backup)

    assert get_ioc(
        copied_db,
        first.id
    ) == second

    assert get_ioc_history(
        copied_db,
        first.id
    ) == [first, second]


def test_unique_backup_names(db, tmp_path):

    first = create_backup(db, tmp_path)

    second = create_backup(db, tmp_path)

    assert first != second

    assert first.exists() and second.exists()


def test_restore_backup(
    db,
    tmp_path,
    ioc_data
):

    first = add_ioc(db, ioc_data)

    backup = create_backup(
        db,
        tmp_path / "backups"
    )

    second = update_ioc(
        db,
        first.id,
        {**ioc_data, "confidence": 0.95},
        expected_version=1
    )

    restored = restore_backup(
        backup,
        tmp_path / "restored.db"
    )

    assert get_ioc(
        Database(restored),
        first.id
    ) == first

    assert get_ioc_history(
        Database(restored),
        first.id
    ) == [first]

    assert get_ioc(
        db,
        first.id
    ) == second


def test_restore_does_not_overwrite(db, tmp_path):

    backup = create_backup(
        db,
        tmp_path / "backups"
    )

    with pytest.raises(FileExistsError):

        restore_backup(
            backup,
            db.db_path
        )

    verify_backup(db.db_path)


def test_missing_source(tmp_path):

    db = Database(
        tmp_path / "missing.db"
    )

    with pytest.raises(FileNotFoundError):

        create_backup(
            db,
            tmp_path / "backups"
        )

    assert not db.db_path.exists()


def test_missing_backup(tmp_path):

    with pytest.raises(FileNotFoundError):

        restore_backup(
            tmp_path / "missing.db",
            tmp_path / "new.db"
        )

    assert not (tmp_path / "new.db").exists()


def test_corrupt_backup(tmp_path):

    corrupt = tmp_path / "corrupt.db"

    corrupt.write_text("Not a database")

    with pytest.raises(sqlite3.DatabaseError):

        restore_backup(
            corrupt,
            tmp_path / "new.db"
        )

    assert not (tmp_path / "new.db").exists()


def test_reject_unrelated_database(tmp_path):

    unrelated = tmp_path / "other.db"

    with sqlite3.connect(unrelated) as conn:

        conn.execute(
            "CREATE TABLE other (id INTEGER)"
        )

    conn.close()

    with pytest.raises(
        ValueError,
        match="Missing ADIS"
    ):

        verify_backup(unrelated)


def test_failed_backup_cleans_destination(tmp_path):

    db = Database(
        tmp_path / "invalid.db"
    )

    with sqlite3.connect(db.db_path) as conn:

        conn.execute(
            "CREATE TABLE other (id INTEGER)"
        )

    conn.close()

    backup_dir = tmp_path / "backups"

    with pytest.raises(
        ValueError,
        match="Missing ADIS"
    ):

        create_backup(db, backup_dir)

    assert list(backup_dir.iterdir()) == []


def test_backup_includes_committed_wal_data(
    db,
    tmp_path,
    ioc_data
):

    conn = sqlite3.connect(db.db_path)

    try:

        conn.execute("PRAGMA journal_mode=WAL")

        conn.execute("PRAGMA wal_autocheckpoint=0")

        ioc = add_ioc(db, ioc_data)

        backup = create_backup(
            db,
            tmp_path / "backups"
        )

        assert get_ioc(
            Database(backup),
            ioc.id
        ) == ioc

    finally:

        conn.close()


def test_verify_rejects_foreign_key_violation(db):

    with db.connection() as conn:

        conn.execute("PRAGMA foreign_keys = OFF")

        conn.execute("""
            INSERT INTO ioc_versions (
                ioc_id,
                version,
                snapshot,
                recorded_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            "MISSING",
            1,
            "{}",
            "2026-12-25T00:00:00Z"
        ))

    with pytest.raises(
        ValueError,
        match="Foreign key"
    ):

        verify_backup(db.db_path)
