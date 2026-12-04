import sqlite3
from pathlib import Path


DB_PATH = Path("data/loglens.db")


def migrate_security_deduplication():

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    connection = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    try:

        connection.execute(
            "PRAGMA foreign_keys = OFF"
        )

        connection.execute("BEGIN IMMEDIATE")

        # Record the original table information.

        old_count, old_max_id = connection.execute("""
            SELECT COUNT(*), MAX(id)
            FROM security_events
        """).fetchone()

        sequence_row = connection.execute("""
            SELECT seq
            FROM sqlite_sequence
            WHERE name = 'security_events'
        """).fetchone()

        old_sequence = (
            sequence_row[0]
            if sequence_row
            else 0
        )

        print("Original events:", old_count)
        print("Original maximum ID:", old_max_id)
        print("Original sequence:", old_sequence)

        # Preserve existing event records for comparison.

        columns = """
            id,
            timestamp,
            component,
            source_ip,
            event_type,
            severity,
            description,
            failed_attempts,
            slack_sent,
            created_at,
            log_id,
            error_fingerprint
        """

        old_records = connection.execute(
            f"""
            SELECT {columns}
            FROM security_events
            ORDER BY id
            """
        ).fetchall()

        # Preserve incident associations.

        old_associations = connection.execute("""
            SELECT event_id, incident_id
            FROM grouped_incident_events
            ORDER BY event_id
        """).fetchall()

        # Create the replacement table without
        # the old table-level UNIQUE constraint.

        connection.execute("""
            CREATE TABLE security_events_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                component TEXT NOT NULL,
                source_ip TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                slack_sent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                log_id INTEGER,
                error_fingerprint TEXT
            )
        """)

        # Copy every existing record.

        connection.execute(f"""
            INSERT INTO security_events_new (
                {columns}
            )
            SELECT {columns}
            FROM security_events
        """)

        new_records = connection.execute(
            f"""
            SELECT {columns}
            FROM security_events_new
            ORDER BY id
            """
        ).fetchall()

        if old_records != new_records:
            raise RuntimeError(
                "Copied records do not match original records"
            )

        print("All original records copied successfully")

        # Replace the original table.

        connection.execute("""
            DROP TABLE security_events
        """)

        connection.execute("""
            ALTER TABLE security_events_new
            RENAME TO security_events
        """)

        # Restore the standard indexes.

        connection.execute("""
            CREATE INDEX idx_security_events_severity
            ON security_events(severity, id)
        """)

        connection.execute("""
            CREATE INDEX idx_security_events_timestamp
            ON security_events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX idx_security_events_log_id
            ON security_events(log_id)
        """)

        connection.execute("""
            CREATE INDEX idx_security_events_fingerprint
            ON security_events(error_fingerprint)
        """)

        # Deduplicate individual log events
        # using their original log identity.

        connection.execute("""
            CREATE UNIQUE INDEX
                idx_security_event_log_identity
            ON security_events(
                log_id,
                event_type
            )
            WHERE log_id IS NOT NULL
        """)

        # Preserve deduplication for aggregate
        # and historical events.

        connection.execute("""
            CREATE UNIQUE INDEX
                idx_security_event_legacy_identity
            ON security_events(
                timestamp,
                component,
                source_ip,
                event_type,
                description
            )
            WHERE log_id IS NULL
        """)

        # Preserve the auto-increment sequence.

        restored_sequence = max(
            old_sequence,
            old_max_id or 0
        )

        connection.execute("""
            DELETE FROM sqlite_sequence
            WHERE name IN (
                'security_events',
                'security_events_new'
            )
        """)

        connection.execute("""
            INSERT INTO sqlite_sequence (
                name,
                seq
            )
            VALUES (?, ?)
        """, (
            "security_events",
            restored_sequence
        ))

        # Verify the migrated table.

        final_records = connection.execute(
            f"""
            SELECT {columns}
            FROM security_events
            ORDER BY id
            """
        ).fetchall()

        final_associations = connection.execute("""
            SELECT event_id, incident_id
            FROM grouped_incident_events
            ORDER BY event_id
        """).fetchall()

        if final_records != old_records:
            raise RuntimeError(
                "Security records changed during migration"
            )

        if final_associations != old_associations:
            raise RuntimeError(
                "Incident associations changed"
            )

        orphan_count = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incident_events g

            LEFT JOIN security_events e
                ON g.event_id = e.id

            WHERE e.id IS NULL
        """).fetchone()[0]

        if orphan_count:
            raise RuntimeError(
                f"Orphan incident associations: {orphan_count}"
            )

        integrity = connection.execute("""
            PRAGMA integrity_check
        """).fetchall()

        if integrity != [("ok",)]:
            raise RuntimeError(
                f"Integrity check failed: {integrity}"
            )

        foreign_key_errors = connection.execute("""
            PRAGMA foreign_key_check
        """).fetchall()

        if foreign_key_errors:
            raise RuntimeError(
                f"Foreign key errors: {foreign_key_errors}"
            )

        connection.commit()

        print("Security events preserved:", len(final_records))
        print("Incident associations preserved:", len(final_associations))
        print("Auto-increment sequence:", restored_sequence)
        print("Orphan associations:", orphan_count)
        print("Integrity check:", integrity)
        print("Foreign key check: PASSED")
        print("SECURITY DEDUPLICATION MIGRATION SUCCESSFUL")

    except Exception as error:

        connection.rollback()

        print("Migration failed:", error)
        print("All uncommitted changes rolled back")

        raise

    finally:

        connection.close()


if __name__ == "__main__":
    migrate_security_deduplication()