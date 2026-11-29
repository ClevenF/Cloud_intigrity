"""Phase 4: independent checkpoints of the audit-log head."""
import json
import shutil

import pytest

from app import audit, db
from app.audit import AuditLog
from app.checkpoints import (CP_BAD_HASH, CP_BAD_LINK, CP_BAD_MAC, CP_GAP, CP_MALFORMED,
                             CP_RECORD_MISMATCH, LOG_TRUNCATED, NO_CHECKPOINT, CheckpointStore)

AUDIT_KEY = b"a" * 32
CP_KEY = b"c" * 32


@pytest.fixture
def conn(tmp_path):
    c = db.connect(str(tmp_path / "db.sqlite3"))
    db.init_db(c)
    yield c
    c.close()


@pytest.fixture
def store(tmp_path):
    return CheckpointStore(str(tmp_path / "cp" / "checkpoints.jsonl"), CP_KEY)


def add(conn, n=1, log=AuditLog(AUDIT_KEY)):
    with db.transaction(conn):
        for _ in range(n):
            log.append(conn, audit.VERIFICATION, details={"status": "INTACT"})


def codes(report):
    return {f.code for f in report.findings}


def lines(store):
    with open(store.path, "rb") as fh:
        return fh.read().splitlines()


def write_lines(store, items):
    with open(store.path, "wb") as fh:
        fh.write(b"".join(line + b"\n" for line in items))


def test_checkpoint_if_due_respects_interval(conn, store):
    add(conn, 2)
    assert store.checkpoint_if_due(conn, interval=3) is None
    add(conn, 1)
    cp = store.checkpoint_if_due(conn, interval=3)
    assert (cp["cp_no"], cp["seq"]) == (1, 3)
    assert store.checkpoint_if_due(conn, interval=1) is None  # head already covered


def test_checkpoints_are_chained_and_verify(conn, store):
    for _ in range(3):
        add(conn)
        store.checkpoint_if_due(conn, 1)
    entries = [json.loads(line) for line in lines(store)]
    assert [e["cp_no"] for e in entries] == [1, 2, 3]
    assert entries[1]["prev_cp_hash"] == entries[0]["cp_hash"]
    report = store.verify(conn)
    assert report.ok and report.checkpoints == 3 and report.latest_seq == 3
    assert report.unanchored_records == 0


def test_unanchored_records_are_counted(conn, store):
    add(conn, 2)
    store.checkpoint_if_due(conn, 1)
    add(conn, 3)
    report = store.verify(conn, interval=10)
    assert report.ok and report.unanchored_records == 3


def test_truncation_below_a_checkpoint_is_detected(conn, store):
    add(conn, 5)
    store.checkpoint_if_due(conn, 1)
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log WHERE seq > 3")
    conn.commit()
    assert LOG_TRUNCATED in codes(store.verify(conn))


def test_rollback_to_an_older_copy_is_detected(conn, store, tmp_path):
    add(conn, 2)
    store.checkpoint_if_due(conn, 1)
    conn.commit()
    shutil.copy(tmp_path / "db.sqlite3", tmp_path / "old.sqlite3")
    add(conn, 2)
    store.checkpoint_if_due(conn, 1)
    old = db.connect(str(tmp_path / "old.sqlite3"))
    try:
        assert LOG_TRUNCATED in codes(store.verify(old))
        assert AuditLog(AUDIT_KEY).verify_chain(old).ok  # the old copy is internally valid
    finally:
        old.close()


def test_history_rewritten_with_the_audit_key_is_detected(conn, store):
    add(conn, 3)
    store.checkpoint_if_due(conn, 1)
    # Attacker holding the audit key rebuilds the log with one record changed.
    rows = [dict(r) for r in db.iter_audit_records(conn)]
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log")
    conn.commit()
    with db.transaction(conn):
        for r in rows:
            details = json.loads(r["details"])
            if r["seq"] == 2:
                details["status"] = "MODIFIED"
            AuditLog(AUDIT_KEY).append(conn, r["event_type"], details=details,
                                       timestamp=r["timestamp"])
    assert AuditLog(AUDIT_KEY).verify_chain(conn).ok  # chain and HMAC are fooled
    assert CP_RECORD_MISMATCH in codes(store.verify(conn))


def test_modified_checkpoint_is_detected(conn, store):
    add(conn)
    store.checkpoint_if_due(conn, 1)
    entry = json.loads(lines(store)[0])
    entry["seq"] = 99
    write_lines(store, [json.dumps(entry).encode()])
    assert codes(store.verify(conn)) & {CP_BAD_HASH, CP_BAD_MAC}


def test_checkpoint_forged_without_key_is_detected(conn, store, tmp_path):
    add(conn)
    forger = CheckpointStore(store.path, b"wrong-key" * 4)
    forger.checkpoint_if_due(conn, 1)
    assert CP_BAD_MAC in codes(store.verify(conn))


def test_deleted_middle_checkpoint_is_detected(conn, store):
    for _ in range(3):
        add(conn)
        store.checkpoint_if_due(conn, 1)
    first, _, third = lines(store)
    write_lines(store, [first, third])
    assert codes(store.verify(conn)) >= {CP_GAP, CP_BAD_LINK}


def test_malformed_line_is_reported(conn, store):
    add(conn)
    store.checkpoint_if_due(conn, 1)
    write_lines(store, lines(store) + [b"{not json"])
    assert CP_MALFORMED in codes(store.verify(conn))
    assert store.latest() is None  # malformed tail is not trusted for chaining


def test_missing_checkpoint_file_is_reported(conn, store):
    add(conn, 2)
    report = store.verify(conn, interval=1)
    assert NO_CHECKPOINT in codes(report)
    assert store.verify(conn, interval=5).ok  # within the allowed window


def test_latest_reads_only_the_tail(conn, store):
    for _ in range(50):
        add(conn)
        store.checkpoint_if_due(conn, 1)
    assert store.latest()["cp_no"] == 50
