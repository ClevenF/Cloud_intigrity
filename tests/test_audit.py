"""Phase 3: canonical serialisation, hash chaining and HMAC authentication."""
import json
import sqlite3

import pytest

from app import audit, db
from app.audit import (BAD_HMAC, BAD_PREV_HASH, BAD_RECORD_HASH, GENESIS_HASH, MALFORMED, SEQ_GAP,
                       AuditLog, CanonicalisationError, canonical_bytes)

KEY = b"k" * 32


@pytest.fixture
def conn(tmp_path):
    c = db.connect(str(tmp_path / "audit.sqlite3"))
    db.init_db(c)
    yield c
    c.close()


@pytest.fixture
def log():
    return AuditLog(KEY)


def append(conn, log, n=5):
    with db.transaction(conn):
        for i in range(n):
            log.append(conn, audit.VERIFICATION, "f" * 32, i + 1, details={"status": "INTACT"})


def raw(conn, sql, params=()):
    """Tamper with the log as an attacker would: drop the guard triggers first."""
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    conn.execute(sql, params)
    conn.commit()


def codes(report):
    return {f.code for f in report.findings}


# --- canonical serialisation ---------------------------------------------------

def test_canonical_form_is_compact_sorted_ascii():
    data = canonical_bytes(1, "e", "verification", None, None, "t", {"b": 1, "a": "é"}, GENESIS_HASH)
    assert data == (b'{"details":{"a":"\\u00e9","b":1},"event_id":"e","event_type":"verification",'
                    b'"file_id":null,"prev_hash":"' + GENESIS_HASH.encode() + b'","seq":1,'
                    b'"timestamp":"t","v":1,"version_no":null}')


def test_canonical_form_does_not_depend_on_key_order():
    a = canonical_bytes(1, "e", "x", None, None, "t", {"a": 1, "b": {"y": 2, "x": 1}}, "0")
    b = canonical_bytes(1, "e", "x", None, None, "t", {"b": {"x": 1, "y": 2}, "a": 1}, "0")
    assert a == b


@pytest.mark.parametrize("bad", [{"f": 1.5}, {"f": [1, 2]}, {1: "x"}, {"f": b"bytes"}])
def test_unsupported_detail_values_are_rejected(bad):
    with pytest.raises(CanonicalisationError):
        canonical_bytes(1, "e", "x", None, None, "t", bad, "0")


def test_unknown_event_type_is_rejected(conn, log):
    with pytest.raises(ValueError):
        with db.transaction(conn):
            log.append(conn, "made_up_event")


# --- appending -------------------------------------------------------------------

def test_records_are_numbered_and_chained(conn, log):
    append(conn, log, 3)
    rows = list(db.iter_audit_records(conn))
    assert [r["seq"] for r in rows] == [1, 2, 3]
    assert rows[0]["prev_hash"] == GENESIS_HASH
    assert rows[1]["prev_hash"] == rows[0]["record_hash"]
    assert rows[2]["prev_hash"] == rows[1]["record_hash"]
    assert len({r["event_id"] for r in rows}) == 3


def test_stored_details_are_canonical_json(conn, log):
    with db.transaction(conn):
        log.append(conn, audit.FILE_CREATED, "f" * 32, details={"name": "x", "a": 1})
    assert db.audit_head(conn)["details"] == '{"a":1,"name":"x"}'


def test_rolled_back_operation_leaves_no_record(conn, log):
    with pytest.raises(RuntimeError):
        with db.transaction(conn):
            log.append(conn, audit.VERIFICATION)
            raise RuntimeError("operation failed")
    assert db.count_audit_records(conn) == 0


def test_triggers_block_accidental_changes(conn, log):
    append(conn, log, 2)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET details = '{}' WHERE seq = 1")
    conn.rollback()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log WHERE seq = 1")
    conn.rollback()


# --- verification ----------------------------------------------------------------

def test_untouched_log_verifies(conn, log):
    append(conn, log, 5)
    report = log.verify_chain(conn)
    assert report.ok and report.records == 5 and report.head_seq == 5


def test_empty_log_verifies(conn, log):
    report = log.verify_chain(conn)
    assert report.ok and report.records == 0 and report.head_hash == GENESIS_HASH


def test_modified_record_is_detected(conn, log):
    append(conn, log)
    raw(conn, "UPDATE audit_log SET details = ? WHERE seq = 3", ('{"status":"MODIFIED"}',))
    report = log.verify_chain(conn)
    assert codes(report) == {BAD_RECORD_HASH, BAD_HMAC}
    assert report.bad_seqs() == {3}


def test_reformatted_details_are_detected(conn, log):
    # Same JSON value, different text: still a modification of the stored record.
    append(conn, log)
    raw(conn, "UPDATE audit_log SET details = ? WHERE seq = 2", ('{"status": "INTACT"}',))
    report = log.verify_chain(conn)
    assert codes(report) == {MALFORMED} and report.bad_seqs() == {2}


def test_changed_event_type_is_detected(conn, log):
    append(conn, log)
    raw(conn, "UPDATE audit_log SET event_type = 'file_created' WHERE seq = 2")
    assert codes(log.verify_chain(conn)) == {BAD_RECORD_HASH, BAD_HMAC}


def test_deleted_record_is_detected(conn, log):
    append(conn, log)
    raw(conn, "DELETE FROM audit_log WHERE seq = 3")
    report = log.verify_chain(conn)
    assert codes(report) == {SEQ_GAP, BAD_PREV_HASH}
    assert report.bad_seqs() == {4}


def test_inserted_record_is_detected(conn, log):
    append(conn, log, 3)
    head = db.audit_head(conn)
    raw(conn, "INSERT INTO audit_log VALUES (10, 'x', 'verification', NULL, NULL, 't', '{}', ?, ?, ?)",
        (head["record_hash"], "0" * 64, "0" * 64))
    assert codes(log.verify_chain(conn)) >= {SEQ_GAP, BAD_RECORD_HASH, BAD_HMAC}


def test_reordered_records_are_detected(conn, log):
    append(conn, log, 4)
    raw(conn, "UPDATE audit_log SET seq = -2 WHERE seq = 2")
    raw(conn, "UPDATE audit_log SET seq = 2 WHERE seq = 3")
    raw(conn, "UPDATE audit_log SET seq = 3 WHERE seq = -2")
    report = log.verify_chain(conn)
    assert BAD_PREV_HASH in codes(report) and BAD_RECORD_HASH in codes(report)


def test_recomputed_chain_without_key_fails_hmac_only(conn, log):
    append(conn, log, 4)
    forged = AuditLog(b"attacker-guess" * 3)  # wrong key: hashes valid, tags not
    rows = [dict(r) for r in db.iter_audit_records(conn)]
    details = json.loads(rows[1]["details"]) | {"status": "MODIFIED"}
    raw(conn, "DELETE FROM audit_log")
    with db.transaction(conn):
        for r in rows:
            d = details if r["seq"] == 2 else json.loads(r["details"])
            forged.append(conn, r["event_type"], r["file_id"], r["version_no"], details=d,
                          timestamp=r["timestamp"])
    assert codes(log.verify_chain(conn)) == {BAD_HMAC}
    assert log.verify_chain(conn, use_hmac=False).ok  # the chain alone is fooled


def test_tail_truncation_is_not_detected_by_the_chain_alone(conn, log):
    """Documented limitation: checkpoints (Phase 4) are needed for this."""
    append(conn, log, 5)
    raw(conn, "DELETE FROM audit_log WHERE seq > 3")
    report = log.verify_chain(conn)
    assert report.ok and report.records == 3


def test_wrong_key_rejects_every_record(conn, log):
    append(conn, log, 3)
    report = AuditLog(b"x" * 32).verify_chain(conn)
    assert codes(report) == {BAD_HMAC} and report.bad_seqs() == {1, 2, 3}


def test_malformed_details_are_reported(conn, log):
    append(conn, log, 2)
    raw(conn, "UPDATE audit_log SET details = 'not json' WHERE seq = 1")
    assert MALFORMED in codes(log.verify_chain(conn))


def test_non_string_tag_does_not_crash(conn, log):
    append(conn, log, 1)
    raw(conn, "UPDATE audit_log SET hmac = 12345 WHERE seq = 1")
    assert codes(log.verify_chain(conn)) == {BAD_HMAC}


def test_authentic_checks_single_records(conn, log):
    append(conn, log, 2)
    record = db.audit_record(conn, 1)
    assert log.authentic(record)
    assert not AuditLog(b"y" * 32).authentic(record)
    assert AuditLog(b"y" * 32).authentic(record, use_hmac=False)
