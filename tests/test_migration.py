"""Databases created by Phase 1 are migrated to the versioned schema without data loss."""
import hashlib
import os
from pathlib import Path

import pytest

from app import create_app, db
from conftest import test_config

# The Phase 1 schema exactly as it shipped (it did not set user_version).
PHASE1_SCHEMA = """
CREATE TABLE files (
    id TEXT PRIMARY KEY, original_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0), sha256 TEXT NOT NULL, uploaded_at TEXT NOT NULL);
CREATE TABLE verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT, file_id TEXT NOT NULL REFERENCES files(id),
    verified_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('INTACT', 'MODIFIED', 'MISSING', 'ERROR')),
    expected_sha256 TEXT NOT NULL, observed_sha256 TEXT, observed_size INTEGER,
    duration_ms REAL NOT NULL, detail TEXT NOT NULL);
CREATE INDEX idx_verifications_file ON verifications (file_id, id);
"""

FILE_ID = "0123456789abcdef0123456789abcdef"
CONTENT = b"phase one data"
DIGEST = hashlib.sha256(CONTENT).hexdigest()


@pytest.fixture
def phase1_db(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = db.connect(path)
    conn.executescript(PHASE1_SCHEMA)
    conn.execute("INSERT INTO files VALUES (?, 'old.txt', ?, ?, '2026-10-01T00:00:00+00:00')",
                 (FILE_ID, len(CONTENT), DIGEST))
    conn.execute("INSERT INTO verifications (file_id, verified_at, status, expected_sha256,"
                 " observed_sha256, observed_size, duration_ms, detail)"
                 " VALUES (?, '2026-10-02T00:00:00+00:00', 'INTACT', ?, ?, ?, 0.1, 'ok')",
                 (FILE_ID, DIGEST, DIGEST, len(CONTENT)))
    conn.commit()
    conn.close()
    storage = tmp_path / "storage"
    storage.mkdir()
    (storage / FILE_ID).write_bytes(CONTENT)  # Phase 1 named objects by file ID
    return path, str(storage)


def test_phase1_database_is_migrated(phase1_db):
    path, _ = phase1_db
    conn = db.connect(path)
    assert db.schema_version(conn) == 1
    db.init_db(conn)
    assert db.schema_version(conn) == db.SCHEMA_VERSION

    assert db.get_file(conn, FILE_ID)["original_name"] == "old.txt"
    version = db.current_version(conn, FILE_ID)
    assert (version["version_no"], version["object_id"], version["sha256"]) == (1, FILE_ID, DIGEST)
    history = db.list_verifications(conn, FILE_ID)
    assert len(history) == 1 and history[0]["version_no"] == 1
    assert version["last_status"] == "INTACT"
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert not {"files_v1", "verifications_v1"} & tables
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()


def test_migrated_files_still_verify_through_the_app(phase1_db):
    path, storage = phase1_db
    app = create_app(test_config(Path(storage).parent, DATABASE=path, STORAGE_DIR=storage))
    client = app.test_client()
    resp = client.post(f"/files/{FILE_ID}/verify", follow_redirects=True)
    assert b"verified 1 version(s): 1 INTACT" in resp.data
    os.remove(os.path.join(storage, FILE_ID))
    resp = client.post(f"/files/{FILE_ID}/verify", follow_redirects=True)
    assert b"File integrity: version 1: MISSING" in resp.data


def test_init_db_is_idempotent(tmp_path):
    conn = db.connect(str(tmp_path / "new.sqlite3"))
    db.init_db(conn)
    db.init_db(conn)
    assert db.schema_version(conn) == db.SCHEMA_VERSION
    conn.close()


def test_newer_schema_is_refused(tmp_path):
    conn = db.connect(str(tmp_path / "future.sqlite3"))
    conn.execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")
    with pytest.raises(RuntimeError, match="newer than this code"):
        db.init_db(conn)
    conn.close()
