-- Schema version 3 (Phase 3): files, append-only versions, verification results
-- and the hash-chained, HMAC-authenticated audit log.
-- Applied to empty databases only; db.py migrates older databases step by step.

CREATE TABLE files (
    id            TEXT PRIMARY KEY,          -- server-generated 32-char hex file ID
    original_name TEXT NOT NULL,             -- sanitised display name, never used as a path
    created_at    TEXT NOT NULL              -- ISO 8601, UTC
);

-- Versions are never updated in place, except to record an authorised deletion.
-- The current version of a file is the one with the highest version_no.
CREATE TABLE versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id       TEXT NOT NULL REFERENCES files(id),
    version_no    INTEGER NOT NULL CHECK (version_no >= 1),
    object_id     TEXT NOT NULL UNIQUE,      -- stored object holding this version's bytes
    uploaded_name TEXT NOT NULL,             -- sanitised name this version was uploaded under
    size_bytes    INTEGER NOT NULL CHECK (size_bytes > 0),
    sha256        TEXT NOT NULL,             -- reference digest (lowercase hex)
    created_at    TEXT NOT NULL,             -- ISO 8601, UTC
    restored_from INTEGER,                   -- version_no whose content this version restores
    deleted_at    TEXT,                      -- set when an authorised deletion removed the object
    UNIQUE (file_id, version_no)
);

CREATE TABLE verifications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         TEXT NOT NULL REFERENCES files(id),
    version_id      INTEGER NOT NULL REFERENCES versions(id),
    verified_at     TEXT NOT NULL,           -- ISO 8601, UTC
    status          TEXT NOT NULL CHECK (status IN ('INTACT', 'MODIFIED', 'MISSING', 'ERROR')),
    expected_sha256 TEXT NOT NULL,           -- reference digest used for this check
    observed_sha256 TEXT,                    -- NULL when the object could not be read
    observed_size   INTEGER,
    duration_ms     REAL NOT NULL,           -- time spent verifying (perf_counter)
    detail          TEXT NOT NULL
);

CREATE INDEX idx_verifications_version ON verifications (version_id, id);
CREATE INDEX idx_verifications_file ON verifications (file_id, id);

-- Audit log: one row per recorded operation. See app/audit.py for the canonical
-- serialisation that record_hash and hmac are computed over. No foreign keys:
-- the log must keep describing files and versions even if their rows are removed.
CREATE TABLE audit_log (
    seq         INTEGER PRIMARY KEY,         -- 1, 2, 3, ... without gaps
    event_id    TEXT NOT NULL UNIQUE,        -- random 32-char hex
    event_type  TEXT NOT NULL,
    file_id     TEXT,
    version_no  INTEGER,
    timestamp   TEXT NOT NULL,               -- ISO 8601, UTC
    details     TEXT NOT NULL,               -- canonical JSON object
    prev_hash   TEXT NOT NULL,               -- record_hash of seq - 1 (64 zeros for seq 1)
    record_hash TEXT NOT NULL,               -- SHA-256 of the canonical record
    hmac        TEXT NOT NULL                -- HMAC-SHA-256 of the canonical record
);

CREATE INDEX idx_audit_file ON audit_log (file_id, seq);

-- Guard against accidental changes by application code. These triggers are NOT
-- a security boundary: anyone with write access to the database can drop them.
-- Tamper evidence comes from the hash chain, the HMAC and the checkpoints.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

PRAGMA user_version = 3;
