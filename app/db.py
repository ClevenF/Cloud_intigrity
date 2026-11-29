"""SQLite database layer.

Query functions take an explicit connection so they can be reused outside a
Flask request (by the experiment scripts, for example). All SQL is
parameterised. Functions that write do not commit: callers group writes with
``transaction()`` so that an operation and its audit record are stored
atomically.
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import click
from flask import current_app, g
from flask.cli import with_appcontext

SCHEMA_PATH = Path(__file__).with_name("schema.sql")
SCHEMA_VERSION = 3

# Each migration upgrades the schema by exactly one version. Their DDL is kept
# frozen here (not read from schema.sql) so that old upgrade paths stay valid
# as schema.sql evolves.
_V2_TABLES = """
CREATE TABLE files (
    id TEXT PRIMARY KEY, original_name TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id TEXT NOT NULL REFERENCES files(id),
    version_no INTEGER NOT NULL CHECK (version_no >= 1),
    object_id TEXT NOT NULL UNIQUE,
    uploaded_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    restored_from INTEGER,
    deleted_at TEXT,
    UNIQUE (file_id, version_no));
CREATE TABLE verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id TEXT NOT NULL REFERENCES files(id),
    version_id INTEGER NOT NULL REFERENCES versions(id),
    verified_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('INTACT', 'MODIFIED', 'MISSING', 'ERROR')),
    expected_sha256 TEXT NOT NULL,
    observed_sha256 TEXT,
    observed_size INTEGER,
    duration_ms REAL NOT NULL,
    detail TEXT NOT NULL);
CREATE INDEX idx_verifications_version ON verifications (version_id, id);
CREATE INDEX idx_verifications_file ON verifications (file_id, id);
"""

# Phase 1 stored one object per file, named by the file ID, with the digest on
# the files row. Each Phase 1 file becomes a file with a single version 1.
MIGRATE_1_TO_2 = f"""
ALTER TABLE files RENAME TO files_v1;
ALTER TABLE verifications RENAME TO verifications_v1;
DROP INDEX IF EXISTS idx_verifications_file;
{_V2_TABLES}
INSERT INTO files (id, original_name, created_at)
    SELECT id, original_name, uploaded_at FROM files_v1;
INSERT INTO versions (file_id, version_no, object_id, uploaded_name, size_bytes, sha256, created_at)
    SELECT id, 1, id, original_name, size_bytes, sha256, uploaded_at FROM files_v1;
INSERT INTO verifications (id, file_id, version_id, verified_at, status, expected_sha256,
                           observed_sha256, observed_size, duration_ms, detail)
    SELECT old.id, old.file_id, ver.id, old.verified_at, old.status, old.expected_sha256,
           old.observed_sha256, old.observed_size, old.duration_ms, old.detail
    FROM verifications_v1 old JOIN versions ver ON ver.file_id = old.file_id;
DROP TABLE verifications_v1;
DROP TABLE files_v1;
PRAGMA user_version = 2;
"""

# Phase 3 adds the audit log. Files that existed before have no audit records;
# the integrity check reports them as unaudited until an operator explicitly
# imports them (flask --app app audit-import-legacy).
MIGRATE_2_TO_3 = """
CREATE TABLE audit_log (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    file_id TEXT,
    version_no INTEGER,
    timestamp TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    hmac TEXT NOT NULL);
CREATE INDEX idx_audit_file ON audit_log (file_id, seq);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
PRAGMA user_version = 3;
"""

MIGRATIONS = {1: MIGRATE_1_TO_2, 2: MIGRATE_2_TO_3}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def transaction(conn):
    """Run a block of writes as one transaction that holds the write lock throughout.

    BEGIN IMMEDIATE takes the lock before the first read, so two concurrent
    requests cannot both read the same audit-log head and append after it.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.rollback()
        raise
    conn.commit()


def schema_version(conn):
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version == 0 and conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'files'"
    ).fetchone():
        return 1  # Phase 1 databases did not set user_version
    return version


def init_db(conn):
    """Create the schema in an empty database, or migrate an older one step by step."""
    version = schema_version(conn)
    if version > SCHEMA_VERSION:
        raise RuntimeError(f"database schema {version} is newer than this code ({SCHEMA_VERSION})")
    if version == 0:
        _run_script(conn, SCHEMA_PATH.read_text(encoding="utf-8"))
        return
    while version < SCHEMA_VERSION:
        _run_script(conn, MIGRATIONS[version])
        version = schema_version(conn)


def _run_script(conn, script):
    conn.execute("PRAGMA foreign_keys = OFF")  # table rebuilds; re-enabled below
    try:
        conn.executescript(f"BEGIN;\n{script}\nCOMMIT;")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


def get_db():
    """Return the connection for the current request, opening it on first use."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@click.command("init-db")
@with_appcontext
def init_db_command():
    """Create the database tables if they do not exist, or migrate them."""
    init_db(get_db())
    click.echo(f"Initialised database at {current_app.config['DATABASE']}")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    conn = connect(app.config["DATABASE"])
    try:
        init_db(conn)
    finally:
        conn.close()


# --- files -----------------------------------------------------------------

def get_file(conn, file_id):
    return conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()


def all_files(conn):
    return conn.execute("SELECT * FROM files ORDER BY id").fetchall()


def list_files(conn):
    """All files, newest first, with details of each file's current version."""
    return conn.execute(
        "SELECT f.*, cur.version_no AS current_version, cur.size_bytes, cur.sha256,"
        "       cur.created_at AS updated_at,"
        "       (SELECT COUNT(*) FROM versions"
        "         WHERE file_id = f.id AND deleted_at IS NULL) AS live_versions"
        " FROM files f"
        " JOIN versions cur ON cur.file_id = f.id AND cur.version_no ="
        "   (SELECT MAX(version_no) FROM versions WHERE file_id = f.id)"
        " ORDER BY f.created_at DESC"
    ).fetchall()


def insert_file(conn, file_id, name, created_at):
    conn.execute(
        "INSERT INTO files (id, original_name, created_at) VALUES (?, ?, ?)",
        (file_id, name, created_at),
    )


# --- versions --------------------------------------------------------------

_VERSION_WITH_STATUS = (
    "SELECT ver.*, v.status AS last_status, v.verified_at AS last_verified_at"
    " FROM versions ver"
    " LEFT JOIN verifications v ON v.id ="
    "   (SELECT MAX(id) FROM verifications WHERE version_id = ver.id)"
)


def insert_version(conn, file_id, object_id, uploaded_name, size_bytes, sha256, created_at,
                   restored_from=None):
    """Append the next version of a file and return the new row."""
    # Computing version_no inside the INSERT keeps numbering atomic.
    conn.execute(
        "INSERT INTO versions (file_id, version_no, object_id, uploaded_name, size_bytes,"
        " sha256, created_at, restored_from)"
        " SELECT ?, COALESCE(MAX(version_no), 0) + 1, ?, ?, ?, ?, ?, ?"
        " FROM versions WHERE file_id = ?",
        (file_id, object_id, uploaded_name, size_bytes, sha256, created_at, restored_from,
         file_id),
    )
    return conn.execute("SELECT * FROM versions WHERE object_id = ?", (object_id,)).fetchone()


def get_version(conn, file_id, version_no):
    return conn.execute(
        _VERSION_WITH_STATUS + " WHERE ver.file_id = ? AND ver.version_no = ?",
        (file_id, version_no),
    ).fetchone()


def current_version(conn, file_id):
    return conn.execute(
        _VERSION_WITH_STATUS + " WHERE ver.file_id = ? ORDER BY ver.version_no DESC LIMIT 1",
        (file_id,),
    ).fetchone()


def list_versions(conn, file_id):
    """All versions of a file, newest first, with their latest verification status."""
    return conn.execute(
        _VERSION_WITH_STATUS + " WHERE ver.file_id = ? ORDER BY ver.version_no DESC",
        (file_id,),
    ).fetchall()


def all_versions(conn):
    return conn.execute("SELECT * FROM versions ORDER BY file_id, version_no").fetchall()


def live_versions(conn, file_id=None):
    """Versions whose objects should exist (not deleted by an authorised request)."""
    sql = _VERSION_WITH_STATUS + " WHERE ver.deleted_at IS NULL"
    params = ()
    if file_id is not None:
        sql += " AND ver.file_id = ?"
        params = (file_id,)
    return conn.execute(sql + " ORDER BY ver.file_id, ver.version_no", params).fetchall()


def mark_version_deleted(conn, version_id, deleted_at):
    conn.execute(
        "UPDATE versions SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL",
        (deleted_at, version_id),
    )


# --- verifications ---------------------------------------------------------

def insert_verification(conn, version, result, verified_at):
    conn.execute(
        "INSERT INTO verifications (file_id, version_id, verified_at, status,"
        " expected_sha256, observed_sha256, observed_size, duration_ms, detail)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            version["file_id"],
            version["id"],
            verified_at,
            result.status,
            result.expected_sha256,
            result.observed_sha256,
            result.observed_size,
            result.duration_ms,
            result.detail,
        ),
    )


def list_verifications(conn, file_id, limit=50):
    """Verification results for a file, newest first, labelled with the version number."""
    return conn.execute(
        "SELECT v.*, ver.version_no FROM verifications v"
        " JOIN versions ver ON ver.id = v.version_id"
        " WHERE v.file_id = ? ORDER BY v.id DESC LIMIT ?",
        (file_id, limit),
    ).fetchall()


# --- audit log -------------------------------------------------------------

def audit_head(conn):
    """The last audit record, or None for an empty log."""
    return conn.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()


def insert_audit_record(conn, record):
    conn.execute(
        "INSERT INTO audit_log (seq, event_id, event_type, file_id, version_no, timestamp,"
        " details, prev_hash, record_hash, hmac)"
        " VALUES (:seq, :event_id, :event_type, :file_id, :version_no, :timestamp,"
        " :details, :prev_hash, :record_hash, :hmac)",
        record,
    )


def iter_audit_records(conn, file_id=None, after_seq=None):
    """Audit records in sequence order (streamed, not loaded at once).

    ``after_seq`` limits them to ``seq > after_seq``; without it every record is
    returned, including any an attacker inserted with a zero or negative number.
    """
    where, params = [], []
    if file_id is not None:
        where.append("file_id = ?")
        params.append(file_id)
    if after_seq is not None:
        where.append("seq > ?")
        params.append(after_seq)
    clause = f" WHERE {' AND '.join(where)}" if where else ""
    return conn.execute(f"SELECT * FROM audit_log{clause} ORDER BY seq", params)


def count_audit_records_upto(conn, seq):
    """Number of audit records with ``seq <= seq``.

    Computed as all records minus those after ``seq`` in one statement (one
    consistent snapshot). A direct range count walks every table page up to
    ``seq``; at 10^6 records that took about 9-12 s, while the total is counted
    from the narrow event-ID index (~0.1 s) and the records after ``seq`` are few.
    """
    return conn.execute(
        "SELECT (SELECT COUNT(*) FROM audit_log)"
        " - (SELECT COUNT(*) FROM audit_log WHERE seq > ?)", (seq,)).fetchone()[0]


def audit_record(conn, seq):
    return conn.execute("SELECT * FROM audit_log WHERE seq = ?", (seq,)).fetchone()


def count_audit_records(conn):
    return conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]


def list_audit_records(conn, limit, offset, event_types=None, file_id=None):
    """A page of audit records, newest first, optionally filtered."""
    where, params = [], []
    if event_types:
        where.append(f"event_type IN ({','.join('?' * len(event_types))})")
        params.extend(event_types)
    if file_id:
        where.append("file_id = ?")
        params.append(file_id)
    clause = f" WHERE {' AND '.join(where)}" if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM audit_log{clause}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM audit_log{clause} ORDER BY seq DESC LIMIT ? OFFSET ?",
        (*params, limit, offset),
    ).fetchall()
    return rows, total
