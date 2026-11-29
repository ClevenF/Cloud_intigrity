"""Simulated attacks on a stored system, grouped by attacker capability.

Every attack works the way a real attacker would: directly on the database
file, the object store and the checkpoint file, never through the
application. Attackers know the record format (Kerckhoffs's principle); what
they lack is the keys, unless their capability level says otherwise.

Capability levels (see docs/threat_model.md):

    A1  write access to the object store only
    A2  A1 + write access to the database (excluding the audit key)
    A3  A2, and actively rewrites the audit log without the audit key
    A4  A3 + the audit HMAC key (e.g. the application host is compromised)
    A5  A4 + the checkpoint key and write access to the checkpoint store
    C   A3 + write (but not key) access to the checkpoint store

Each attack function takes ``(target, rng)`` and returns a short description
of what it did. They run only against the throw-away test systems created by
experiments/env.py.
"""
import json
import os
import shutil
import sqlite3
from dataclasses import dataclass

from app.audit import canonical_bytes, canonical_json, hmac_hex, sha256_hex
from app.checkpoints import GENESIS_HASH as CP_GENESIS


@dataclass
class Target:
    db_path: str
    storage_dir: str
    checkpoint_path: str
    audit_key: bytes = None        # only for A4/A5 attacks
    checkpoint_key: bytes = None   # only for A5 attacks
    snapshot_dir: str = None       # only for rollback attacks


@dataclass(frozen=True)
class Attack:
    id: str
    capability: str
    title: str
    func: object
    needs_snapshot: bool = False


class AttackNotApplicable(Exception):
    """The generated system has nothing this attack can target."""


# --- helpers -----------------------------------------------------------------

_open_connections = []


def _open(target):
    conn = sqlite3.connect(target.db_path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    _open_connections.append(conn)
    return conn


def close_connections():
    """Close every connection an attack opened (Windows keeps open files locked)."""
    while _open_connections:
        _open_connections.pop().close()


def _unlock_audit(conn):
    """Drop the append-only triggers, as anyone with write access to the file can."""
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")


def _object_path(target, object_id):
    return os.path.join(target.storage_dir, object_id)


def _live_versions(conn):
    return conn.execute("SELECT * FROM versions WHERE deleted_at IS NULL "
                        "ORDER BY file_id, version_no").fetchall()


def _pick(rng, rows, what="target"):
    if not rows:
        raise AttackNotApplicable(f"no {what} available")
    return rows[rng.randrange(len(rows))]


def _records(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY seq")]


def _rewrite_log(conn, records, key=None):
    """Replace the whole log with ``records``, renumbered and re-chained.

    Hashes are always recomputed. HMAC tags are recomputed only with ``key``;
    otherwise each record keeps whatever tag it had, which no longer matches.
    """
    prev = "0" * 64
    rewritten = []
    for seq, rec in enumerate(records, start=1):
        details = json.loads(rec["details"]) if isinstance(rec["details"], str) else rec["details"]
        data = canonical_bytes(seq, rec["event_id"], rec["event_type"], rec["file_id"],
                               rec["version_no"], rec["timestamp"], details, prev)
        rec = {**rec, "seq": seq, "details": canonical_json(details), "prev_hash": prev,
               "record_hash": sha256_hex(data)}
        if key is not None:
            rec["hmac"] = hmac_hex(key, data)
        rewritten.append(rec)
        prev = rec["record_hash"]
    _unlock_audit(conn)
    conn.execute("BEGIN")
    conn.execute("DELETE FROM audit_log")
    conn.executemany(
        "INSERT INTO audit_log (seq, event_id, event_type, file_id, version_no, timestamp, details,"
        " prev_hash, record_hash, hmac) VALUES (:seq, :event_id, :event_type, :file_id,"
        " :version_no, :timestamp, :details, :prev_hash, :record_hash, :hmac)", rewritten)
    conn.execute("COMMIT")
    return rewritten


def _substitute_reference(target, conn, rng):
    """Replace a live version's bytes and its digest/size in the database."""
    version = _pick(rng, _live_versions(conn), "live version")
    forged = b"attacker-controlled content " + os.urandom(16).hex().encode() + b"\n"
    with open(_object_path(target, version["object_id"]), "wb") as fh:
        fh.write(forged)
    conn.execute("UPDATE versions SET sha256 = ?, size_bytes = ? WHERE id = ?",
                 (sha256_hex(forged), len(forged), version["id"]))
    return version, sha256_hex(forged), len(forged)


def _patch_version_event(records, version, sha256, size):
    """Edit the audit record that created ``version`` to describe the forged content."""
    for rec in records:
        if (rec["event_type"] in ("version_created", "version_restored", "legacy_import")
                and rec["file_id"] == version["file_id"]
                and rec["version_no"] == version["version_no"]):
            details = json.loads(rec["details"])
            details.update(sha256=sha256, size=size)
            rec["details"] = canonical_json(details)
            return
    raise AttackNotApplicable("no audit record for the chosen version")


# --- A1: object store only -----------------------------------------------------

def modify_content(target, rng):
    conn = _open(target)
    v = _pick(rng, _live_versions(conn))
    with open(_object_path(target, v["object_id"]), "ab") as fh:
        fh.write(b"appended by attacker\n")
    return f"appended bytes to v{v['version_no']} of {v['file_id'][:8]}"


def flip_byte(target, rng):
    conn = _open(target)
    v = _pick(rng, _live_versions(conn))
    path = _object_path(target, v["object_id"])
    data = bytearray(open(path, "rb").read())
    i = rng.randrange(len(data))
    data[i] ^= 0x01
    open(path, "wb").write(bytes(data))
    return f"flipped one bit at offset {i} of v{v['version_no']} (same size)"


def delete_object(target, rng):
    conn = _open(target)
    v = _pick(rng, _live_versions(conn))
    os.remove(_object_path(target, v["object_id"]))
    return f"deleted stored object of v{v['version_no']}"


def swap_objects(target, rng):
    conn = _open(target)
    rows = _live_versions(conn)
    pairs = [(a, b) for i, a in enumerate(rows) for b in rows[i + 1:] if a["sha256"] != b["sha256"]]
    a, b = _pick(rng, pairs, "pair of distinct versions")
    pa, pb = _object_path(target, a["object_id"]), _object_path(target, b["object_id"])
    tmp = pa + ".swap"
    os.replace(pa, tmp)
    os.replace(pb, pa)
    os.replace(tmp, pb)
    return "swapped the stored objects of two versions"


# --- A2: object store + database (audit log untouched) -------------------------

def substitute_reference(target, rng):
    conn = _open(target)
    v, _, _ = _substitute_reference(target, conn, rng)
    return f"replaced v{v['version_no']} content and its reference digest in the database"


def hide_deletion(target, rng):
    conn = _open(target)
    rows = [v for v in _live_versions(conn)
            if v["version_no"] < conn.execute("SELECT MAX(version_no) FROM versions WHERE "
                                              "file_id = ?", (v["file_id"],)).fetchone()[0]]
    v = _pick(rng, rows, "non-current live version")
    os.remove(_object_path(target, v["object_id"]))
    conn.execute("UPDATE versions SET deleted_at = '2026-01-01T00:00:00+00:00' WHERE id = ?",
                 (v["id"],))
    return f"deleted v{v['version_no']} and marked it as an authorised deletion"


def inject_version(target, rng):
    conn = _open(target)
    f = _pick(rng, conn.execute("SELECT * FROM files").fetchall(), "file")
    forged = b"injected version\n"
    object_id = os.urandom(16).hex()
    with open(_object_path(target, object_id), "wb") as fh:
        fh.write(forged)
    conn.execute(
        "INSERT INTO versions (file_id, version_no, object_id, uploaded_name, size_bytes, sha256,"
        " created_at) SELECT ?, MAX(version_no) + 1, ?, 'injected.txt', ?, ?, "
        "'2026-01-01T00:00:00+00:00' FROM versions WHERE file_id = ?",
        (f["id"], object_id, len(forged), sha256_hex(forged), f["id"]))
    return "added a new current version directly to the database"


def rollback_snapshot(target, rng):
    """Restore an older copy of the database and object store (a valid past state)."""
    if not target.snapshot_dir:
        raise AttackNotApplicable("no snapshot")
    shutil.copy2(os.path.join(target.snapshot_dir, "db.sqlite3"), target.db_path)
    shutil.rmtree(target.storage_dir)
    shutil.copytree(os.path.join(target.snapshot_dir, "storage"), target.storage_dir)
    return "restored database and object store from an older snapshot"


# --- A3: audit log rewritten without the key ------------------------------------

def substitute_and_rechain(target, rng):
    conn = _open(target)
    v, sha, size = _substitute_reference(target, conn, rng)
    records = _records(conn)
    _patch_version_event(records, v, sha, size)
    _rewrite_log(conn, records)
    return "substituted a reference digest, edited its audit record and recomputed the hash chain"


def modify_record_naive(target, rng):
    conn = _open(target)
    rec = _pick(rng, _records(conn), "audit record")
    details = json.loads(rec["details"])
    details["tampered"] = True
    _unlock_audit(conn)
    conn.execute("UPDATE audit_log SET details = ? WHERE seq = ?",
                 (canonical_json(details), rec["seq"]))
    return f"edited audit record {rec['seq']} in place"


def modify_record_rechained(target, rng):
    conn = _open(target)
    records = _records(conn)
    rec = _pick(rng, records, "audit record")
    details = json.loads(rec["details"])
    details["tampered"] = True
    rec["details"] = canonical_json(details)
    _rewrite_log(conn, records)
    return f"edited audit record {rec['seq']} and recomputed the hash chain"


def delete_record_naive(target, rng):
    conn = _open(target)
    records = _records(conn)
    rec = _pick(rng, records[:-1], "non-final audit record")
    _unlock_audit(conn)
    conn.execute("DELETE FROM audit_log WHERE seq = ?", (rec["seq"],))
    return f"deleted audit record {rec['seq']}"


def delete_record_rechained(target, rng):
    conn = _open(target)
    records = _records(conn)
    rec = _pick(rng, records[:-1], "non-final audit record")
    records.remove(rec)
    _rewrite_log(conn, records)
    return f"deleted audit record {rec['seq']}, renumbered and recomputed the hash chain"


def _forged_record(rng, records):
    return {"event_id": os.urandom(16).hex(), "event_type": "verification",
            "file_id": rng.choice(records)["file_id"], "version_no": 1,
            "timestamp": "2026-01-01T00:00:00+00:00",
            "details": canonical_json({"status": "INTACT", "action": "verify"}),
            "hmac": os.urandom(32).hex()}


def insert_record_naive(target, rng):
    """Insert a forged record in the middle by renumbering the later ones."""
    conn = _open(target)
    records = _records(conn)
    position = rng.randrange(1, len(records))
    records.insert(position, _forged_record(rng, records))
    # Renumber only; hashes of the original records are kept as they were.
    _unlock_audit(conn)
    conn.execute("BEGIN")
    conn.execute("DELETE FROM audit_log")
    prev = records[position - 1]["record_hash"]
    for seq, rec in enumerate(records, start=1):
        if "record_hash" not in rec:  # the forged one: give it a self-consistent hash
            details = json.loads(rec["details"])
            rec["prev_hash"] = prev
            rec["record_hash"] = sha256_hex(canonical_bytes(
                seq, rec["event_id"], rec["event_type"], rec["file_id"], rec["version_no"],
                rec["timestamp"], details, prev))
        conn.execute(
            "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, rec["event_id"], rec["event_type"], rec["file_id"], rec["version_no"],
             rec["timestamp"], rec["details"], rec["prev_hash"], rec["record_hash"], rec["hmac"]))
    conn.execute("COMMIT")
    return f"inserted a forged record at position {position + 1}"


def append_forged_record(target, rng):
    """Append a forged record with a correct hash link but no valid HMAC."""
    conn = _open(target)
    records = _records(conn)
    records.append(_forged_record(rng, records))
    _rewrite_log(conn, records)
    return "appended a forged, correctly chained record"


def reorder_records_naive(target, rng):
    conn = _open(target)
    records = _records(conn)
    i = rng.randrange(len(records) - 1)
    a, b = records[i], records[i + 1]
    _unlock_audit(conn)
    conn.execute("BEGIN")
    conn.execute("DELETE FROM audit_log WHERE seq IN (?, ?)", (a["seq"], b["seq"]))
    for seq, rec in ((a["seq"], b), (b["seq"], a)):
        conn.execute("INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (seq, rec["event_id"], rec["event_type"], rec["file_id"], rec["version_no"],
                      rec["timestamp"], rec["details"], rec["prev_hash"], rec["record_hash"],
                      rec["hmac"]))
    conn.execute("COMMIT")
    return f"swapped audit records {a['seq']} and {b['seq']}"


def reorder_records_rechained(target, rng):
    conn = _open(target)
    records = _records(conn)
    i = rng.randrange(len(records) - 1)
    records[i], records[i + 1] = records[i + 1], records[i]
    _rewrite_log(conn, records)
    return f"swapped audit records {i + 1} and {i + 2} and recomputed the hash chain"


def truncate_tail(target, rng):
    conn = _open(target)
    records = _records(conn)
    k = rng.randint(1, min(10, len(records) - 1))
    _unlock_audit(conn)
    conn.execute("DELETE FROM audit_log WHERE seq > ?", (len(records) - k,))
    return f"removed the newest {k} audit record(s)"


# --- A4: audit key stolen ----------------------------------------------------------

def substitute_with_audit_key(target, rng):
    conn = _open(target)
    v, sha, size = _substitute_reference(target, conn, rng)
    records = _records(conn)
    _patch_version_event(records, v, sha, size)
    _rewrite_log(conn, records, key=target.audit_key)
    return "substituted a reference digest and re-signed the whole log with the stolen audit key"


def erase_event_with_audit_key(target, rng):
    """Cover-up: remove one record (e.g. a violation) and re-sign the log."""
    conn = _open(target)
    records = _records(conn)
    rec = _pick(rng, records[:-1], "non-final audit record")
    records.remove(rec)
    _rewrite_log(conn, records, key=target.audit_key)
    return f"erased audit record {rec['seq']} and re-signed the log with the stolen audit key"


# --- C: checkpoint store writable, checkpoint key not known -----------------------

def tamper_checkpoint(target, rng):
    lines = open(target.checkpoint_path, "rb").read().splitlines()
    i = rng.randrange(len(lines))
    cp = json.loads(lines[i])
    cp["record_hash"] = os.urandom(32).hex()
    lines[i] = canonical_json(cp).encode()
    open(target.checkpoint_path, "wb").write(b"\n".join(lines) + b"\n")
    return f"altered checkpoint {cp['cp_no']}"


def truncate_log_and_checkpoints(target, rng):
    """Delete the newest checkpoints and the log records they covered.

    Possible only if the checkpoint store is not append-only. Expected to go
    undetected: this is why the store must be write-once.
    """
    lines = open(target.checkpoint_path, "rb").read().splitlines()
    if len(lines) < 2:
        raise AttackNotApplicable("fewer than two checkpoints")
    keep = rng.randint(1, len(lines) - 1)
    kept_seq = json.loads(lines[keep - 1])["seq"]
    open(target.checkpoint_path, "wb").write(b"\n".join(lines[:keep]) + b"\n")
    conn = _open(target)
    _unlock_audit(conn)
    conn.execute("DELETE FROM audit_log WHERE seq > ?", (kept_seq,))
    return f"kept {keep} checkpoint(s) and truncated the log to record {kept_seq}"


def rollback_and_trim_checkpoints(target, rng):
    """Roll back to a snapshot AND delete the checkpoints written after it.

    The result is a complete, authentic past state. Expected to go undetected:
    it shows why the checkpoint store must be append-only (write-once).
    """
    if not target.snapshot_dir:
        raise AttackNotApplicable("no snapshot")
    snap = sqlite3.connect(os.path.join(target.snapshot_dir, "db.sqlite3"))
    try:
        snap_head = snap.execute("SELECT COALESCE(MAX(seq), 0) FROM audit_log").fetchone()[0]
    finally:
        snap.close()
    lines = open(target.checkpoint_path, "rb").read().splitlines()
    kept = [line for line in lines if json.loads(line)["seq"] <= snap_head]
    with open(target.checkpoint_path, "wb") as fh:
        fh.write(b"".join(line + b"\n" for line in kept))
    rollback_snapshot(target, rng)
    return f"rolled back to record {snap_head} and deleted {len(lines) - len(kept)} newer checkpoint(s)"


# --- A5: every key and every store ------------------------------------------------

def full_rewrite_all_keys(target, rng):
    conn = _open(target)
    v, sha, size = _substitute_reference(target, conn, rng)
    records = _records(conn)
    _patch_version_event(records, v, sha, size)
    rewritten = _rewrite_log(conn, records, key=target.audit_key)
    # Rebuild the checkpoint file so it matches the forged log exactly.
    old = [json.loads(line) for line in open(target.checkpoint_path, "rb").read().splitlines()]
    prev, lines = CP_GENESIS, []
    for cp in old:
        body = {"v": 1, "cp_no": cp["cp_no"], "seq": cp["seq"],
                "record_hash": rewritten[cp["seq"] - 1]["record_hash"],
                "created_at": cp["created_at"], "prev_cp_hash": prev}
        data = canonical_json(body).encode("ascii")
        full = {**body, "cp_hash": sha256_hex(data), "mac": hmac_hex(target.checkpoint_key, data)}
        lines.append(canonical_json(full).encode("ascii"))
        prev = full["cp_hash"]
    open(target.checkpoint_path, "wb").write(b"\n".join(lines) + b"\n")
    return "substituted a reference digest and rewrote the log and every checkpoint with all keys"


ATTACKS = [
    Attack("modify_content", "A1", "Append data to a stored object", modify_content),
    Attack("flip_byte", "A1", "Same-size bit flip in a stored object", flip_byte),
    Attack("delete_object", "A1", "Delete a stored object", delete_object),
    Attack("swap_objects", "A1", "Swap two versions' stored objects", swap_objects),
    Attack("substitute_reference", "A2", "Replace object and its reference digest", substitute_reference),
    Attack("hide_deletion", "A2", "Delete object and mark it as authorised deletion", hide_deletion),
    Attack("inject_version", "A2", "Insert a forged version row", inject_version),
    Attack("rollback_snapshot", "A2", "Roll database and storage back to a snapshot", rollback_snapshot,
           needs_snapshot=True),
    Attack("modify_record_naive", "A3", "Edit an audit record in place", modify_record_naive),
    Attack("delete_record_naive", "A3", "Delete an audit record", delete_record_naive),
    Attack("insert_record_naive", "A3", "Insert a forged audit record mid-log", insert_record_naive),
    Attack("reorder_records_naive", "A3", "Swap two adjacent audit records", reorder_records_naive),
    Attack("truncate_tail", "A3", "Remove the newest audit records", truncate_tail),
    Attack("modify_record_rechained", "A3", "Edit a record and recompute the hash chain", modify_record_rechained),
    Attack("delete_record_rechained", "A3", "Delete a record and recompute the hash chain", delete_record_rechained),
    Attack("append_forged_record", "A3", "Append a correctly chained forged record", append_forged_record),
    Attack("reorder_records_rechained", "A3", "Reorder records and recompute the hash chain", reorder_records_rechained),
    Attack("substitute_and_rechain", "A3", "Substitute digest, edit its record, recompute chain", substitute_and_rechain),
    Attack("substitute_with_audit_key", "A4", "Substitute digest and re-sign log with audit key", substitute_with_audit_key),
    Attack("erase_event_with_audit_key", "A4", "Erase a record and re-sign log with audit key", erase_event_with_audit_key),
    Attack("tamper_checkpoint", "C", "Alter a checkpoint without the checkpoint key", tamper_checkpoint),
    Attack("truncate_log_and_checkpoints", "C", "Delete newest checkpoints and matching log tail", truncate_log_and_checkpoints),
    Attack("rollback_and_trim_checkpoints", "C", "Roll back and delete newer checkpoints",
           rollback_and_trim_checkpoints, needs_snapshot=True),
    Attack("full_rewrite_all_keys", "A5", "Rewrite log and checkpoints with every key", full_rewrite_all_keys),
]
ATTACKS_BY_ID = {a.id: a for a in ATTACKS}
