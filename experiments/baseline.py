"""The baseline system for performance comparison (variant B0).

A deliberately minimal hash-based integrity checker, equivalent to Phase 1:
files are stored under generated IDs, a SHA-256 reference digest is kept in
SQLite, and verification re-hashes the object and records the result. It has
no versions, audit log or checkpoints. An update overwrites the file (the old
content is discarded), as in a conventional store.

It reuses the framework's object store and verification routine, so any
measured difference comes from the added mechanisms, not from a different
hashing or storage implementation.
"""
import os

from app import db
from app.integrity import verify_object
from app.storage import LocalObjectStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY, object_id TEXT NOT NULL, size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL, uploaded_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT, file_id TEXT NOT NULL REFERENCES files(id),
    verified_at TEXT NOT NULL, status TEXT NOT NULL, observed_sha256 TEXT,
    duration_ms REAL NOT NULL);
"""


class BaselineSystem:
    def __init__(self, root):
        os.makedirs(root, exist_ok=True)
        self.db_path = os.path.join(root, "baseline.sqlite3")
        self.conn = db.connect(self.db_path)
        self.conn.executescript(SCHEMA)
        self.store = LocalObjectStore(os.path.join(root, "storage"))

    def upload(self, stream):
        object_id, size, digest = self.store.put(stream)
        file_id = object_id
        with db.transaction(self.conn):
            self.conn.execute("INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                              (file_id, object_id, size, digest, db.utc_now()))
        return file_id

    def update(self, file_id, stream):
        """Replace a file's content: the previous content is not kept."""
        old = self.conn.execute("SELECT object_id FROM files WHERE id = ?", (file_id,)).fetchone()
        object_id, size, digest = self.store.put(stream)
        with db.transaction(self.conn):
            self.conn.execute("UPDATE files SET object_id = ?, size_bytes = ?, sha256 = ? "
                              "WHERE id = ?", (object_id, size, digest, file_id))
        self.store.delete(old["object_id"])

    def verify(self, file_id, record=True):
        row = self.conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
        result = verify_object(self.store.path_for(row["object_id"]), row["sha256"])
        if record:
            with db.transaction(self.conn):
                self.conn.execute(
                    "INSERT INTO verifications (file_id, verified_at, status, observed_sha256,"
                    " duration_ms) VALUES (?, ?, ?, ?, ?)",
                    (file_id, db.utc_now(), result.status, result.observed_sha256,
                     result.duration_ms))
        return result

    def close(self):
        self.conn.close()
