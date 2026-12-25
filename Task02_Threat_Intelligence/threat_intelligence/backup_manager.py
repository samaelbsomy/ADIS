
import os
import sqlite3

from contextlib import closing
from pathlib import Path
from uuid import uuid4

from threat_intelligence.config import BACKUP_DIR
from threat_intelligence.database import Database
from threat_intelligence.schemas import utc_now


REQUIRED_TABLES = {
    "iocs",
    "rules",
    "ioc_versions",
    "rule_versions",
    "audit_logs"
}


def _open_read_only(path: Path):

    return sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro",
        uri=True,
        timeout=10
    )


def verify_backup(
    backup_path: str | Path
) -> None:

    path = Path(backup_path)

    if not path.is_file():
        raise FileNotFoundError(path)

    with closing(_open_read_only(path)) as conn:

        # Check database integrity

        integrity = conn.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        if integrity != [("ok",)]:
            raise ValueError(
                "Database integrity check failed"
            )

        # Check relationships between tables

        if conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchone() is not None:

            raise ValueError("Foreign key check failed")

        # Check required ADIS tables

        tables = {
            row[0] for row in conn.execute("""
                SELECT name FROM sqlite_master
                WHERE type = 'table'
            """)
        }

        if not REQUIRED_TABLES.issubset(tables):

            raise ValueError(
                "Missing ADIS database tables"
            )


def _copy_database(
    source: Path,
    destination: Path
) -> Path:

    if not source.is_file():
        raise FileNotFoundError(source)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Reserve a new file.
    # Never overwrite an existing database.

    fd = os.open(
        destination,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
        0o600
    )

    os.close(fd)

    try:

        with closing(_open_read_only(source)) as src:

            with closing(
                sqlite3.connect(destination)
            ) as dst:

                src.backup(dst)

        # Verify the copied database

        verify_backup(destination)

    except Exception:

        # Remove incomplete or invalid backup

        destination.unlink(missing_ok=True)

        raise

    return destination


def create_backup(
    db: Database,
    backup_dir: str | Path = BACKUP_DIR
) -> Path:

    timestamp = utc_now().strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    filename = (
        f"adis_{timestamp}_{uuid4().hex[:8]}.db"
    )

    destination = Path(backup_dir) / filename

    return _copy_database(
        db.db_path,
        destination
    )


def restore_backup(
    backup_path: str | Path,
    destination: str | Path
) -> Path:

    source = Path(backup_path)

    # Validate backup before restoration

    verify_backup(source)

    # Recover to a fresh database,
    # not the running database.

    return _copy_database(
        source,
        Path(destination)
    )
