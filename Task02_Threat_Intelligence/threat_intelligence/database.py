
import sqlite3

from pathlib import Path
from contextlib import contextmanager

from threat_intelligence.config import DATABASE_PATH


class Database:

    def __init__(self, db_path=DATABASE_PATH):

        self.db_path = Path(db_path)

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

    @contextmanager
    def connection(self):

        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10
        )

        conn.row_factory = sqlite3.Row

        conn.execute("PRAGMA foreign_keys = ON")

        try:

            yield conn
            conn.commit()

        except Exception:

            conn.rollback()
            raise

        finally:

            conn.close()

    def initialize(self):

        with self.connection() as conn:

            conn.executescript("""
                
                CREATE TABLE IF NOT EXISTS iocs (

                    id TEXT PRIMARY KEY,
                    type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT NOT NULL,

                    confidence REAL NOT NULL
                        CHECK(confidence BETWEEN 0 AND 1),

                    version INTEGER NOT NULL DEFAULT 1
                        CHECK(version >= 1),

                    enabled INTEGER NOT NULL DEFAULT 0
                        CHECK(enabled IN (0, 1)),

                    validity_status TEXT NOT NULL
                        DEFAULT 'pending'
                        CHECK(validity_status IN (
                            'pending',
                            'valid',
                            'invalid',
                            'expired'
                        )),

                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT,

                    UNIQUE(type, value),

                    CHECK(
                        enabled = 0 OR
                        validity_status = 'valid'
                    )
                );


                CREATE TABLE IF NOT EXISTS rules (

                    rule_id TEXT PRIMARY KEY,

                    module TEXT NOT NULL
                        CHECK(module IN (
                            'process',
                            'network',
                            'persistence'
                        )),

                    rule_json TEXT NOT NULL
                        CHECK(json_valid(rule_json)),

                    source TEXT NOT NULL,

                    confidence REAL NOT NULL
                        CHECK(confidence BETWEEN 0 AND 1),

                    version INTEGER NOT NULL DEFAULT 1
                        CHECK(version >= 1),

                    enabled INTEGER NOT NULL DEFAULT 0
                        CHECK(enabled IN (0, 1)),

                    validity_status TEXT NOT NULL
                        DEFAULT 'pending'
                        CHECK(validity_status IN (
                            'pending',
                            'valid',
                            'invalid',
                            'expired'
                        )),

                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT,

                    CHECK(
                        enabled = 0 OR
                        validity_status = 'valid'
                    )
                );


                CREATE TABLE IF NOT EXISTS ioc_versions (

                    history_id INTEGER PRIMARY KEY
                        AUTOINCREMENT,

                    ioc_id TEXT NOT NULL,

                    version INTEGER NOT NULL
                        CHECK(version >= 1),

                    snapshot TEXT NOT NULL
                        CHECK(json_valid(snapshot)),

                    recorded_at TEXT NOT NULL,

                    UNIQUE(ioc_id, version),

                    FOREIGN KEY (ioc_id)
                        REFERENCES iocs(id)
                        ON DELETE RESTRICT
                );


                CREATE TABLE IF NOT EXISTS rule_versions (

                    history_id INTEGER PRIMARY KEY
                        AUTOINCREMENT,

                    rule_id TEXT NOT NULL,

                    version INTEGER NOT NULL
                        CHECK(version >= 1),

                    snapshot TEXT NOT NULL
                        CHECK(json_valid(snapshot)),

                    recorded_at TEXT NOT NULL,

                    UNIQUE(rule_id, version),

                    FOREIGN KEY (rule_id)
                        REFERENCES rules(rule_id)
                        ON DELETE RESTRICT
                );


                CREATE TABLE IF NOT EXISTS audit_logs (

                    log_id INTEGER PRIMARY KEY
                        AUTOINCREMENT,

                    entity_type TEXT NOT NULL,
                    entity_id TEXT,

                    action TEXT NOT NULL,

                    result TEXT NOT NULL
                        CHECK(result IN (
                            'success',
                            'failure'
                        )),

                    details TEXT,

                    timestamp TEXT NOT NULL
                );


                CREATE INDEX IF NOT EXISTS idx_iocs_active
                    ON iocs(enabled, validity_status);


                CREATE INDEX IF NOT EXISTS idx_rules_active
                    ON rules(module, enabled, validity_status);


                CREATE INDEX IF NOT EXISTS idx_audit_entity
                    ON audit_logs(entity_type, entity_id);

            """)

            self._install_rule_guards(conn)
            

    def _install_rule_guards(self, conn):

        def invalid_rule(prefix=""):

            payload = f"{prefix}rule_json"
            rule_id = f"{prefix}rule_id"
            enabled = f"{prefix}enabled"

            return f"""
                CASE
                    WHEN json_valid({payload}) IS NOT 1
                        THEN 1

                    WHEN json_type({payload}) IS NOT 'object'
                        THEN 1

                    WHEN {rule_id} IS NULL
                        THEN 1

                    WHEN json_type({payload}, '$.rule_id')
                         IS NOT 'text'
                        THEN 1

                    WHEN json_extract({payload}, '$.rule_id')
                         IS NOT {rule_id}
                        THEN 1

                    WHEN COALESCE(
                        json_type({payload}, '$.enabled'), ''
                    ) NOT IN ('true', 'false')
                        THEN 1

                    WHEN json_extract({payload}, '$.enabled')
                         IS NOT {enabled}
                        THEN 1

                    ELSE 0
                END
            """

        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute(f"""
            SELECT rule_id
            FROM rules
            WHERE {invalid_rule()} = 1
            LIMIT 1
        """).fetchone()

        if existing is not None:

            raise ValueError(
                f"Inconsistent existing rule: "
                f"{existing['rule_id']}"
            )

        for event in ("INSERT", "UPDATE"):

            conn.execute(f"""
                CREATE TRIGGER IF NOT EXISTS
                rules_guard_{event.lower()}

                BEFORE {event} ON rules

                FOR EACH ROW

                WHEN {invalid_rule("NEW.")} = 1

                BEGIN

                    SELECT RAISE(
                        ABORT,
                        'Inconsistent rule JSON'
                    );

                END
            """)

    def get_tables(self):

        with self.connection() as conn:

            rows = conn.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name NOT LIKE 'sqlite_%'
                ORDER BY name
            """).fetchall()

            return [row["name"] for row in rows]
