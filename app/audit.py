"""Tamper-evident audit log: hash chaining plus HMAC-SHA-256 authentication.

Canonical serialisation (format version 1)
------------------------------------------
Each record is serialised, for both hashing and authentication, as the UTF-8
JSON encoding of this object, with keys sorted, no insignificant whitespace,
non-ASCII characters escaped (``\\uXXXX``) and no floating-point numbers::

    {"details": {...}, "event_id": "...", "event_type": "...", "file_id": "..." | null,
     "prev_hash": "<64 hex>", "seq": <int>, "timestamp": "...", "v": 1,
     "version_no": <int> | null}

``details`` may contain only strings, integers, booleans, null and nested
objects of the same. The stored ``details`` column must hold exactly this
canonical JSON; verification rejects any other text, so even formatting
changes to a stored record are detected.

    record_hash = SHA-256(canonical)
    hmac        = HMAC-SHA-256(audit_key, canonical)

``prev_hash`` is the previous record's ``record_hash`` (64 zeros for seq 1), so
each record commits to the whole history before it. The hash chain detects
modification, deletion, insertion and reordering by anyone who does not
recompute the chain; the HMAC stops anyone without the key from recomputing it.
Neither detects truncation of the newest records or rollback of the whole
database to an older copy: that needs the independent checkpoints
(app/checkpoints.py).

This module has no Flask dependency so experiment scripts can call it.
"""
import hashlib
import hmac as hmac_lib
import json
import uuid
from dataclasses import dataclass, field

from . import db

FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64

# Event types
FILE_CREATED = "file_created"
VERSION_CREATED = "version_created"
VERSION_RESTORED = "version_restored"
VERSION_DELETED = "version_deleted"
VERIFICATION = "verification"
INTEGRITY_VIOLATION = "integrity_violation"
SYSTEM_CHECK = "system_check"
LEGACY_IMPORT = "legacy_import"

EVENT_TYPES = (FILE_CREATED, VERSION_CREATED, VERSION_RESTORED, VERSION_DELETED,
               VERIFICATION, INTEGRITY_VIOLATION, SYSTEM_CHECK, LEGACY_IMPORT)
SECURITY_EVENT_TYPES = (INTEGRITY_VIOLATION, SYSTEM_CHECK)

# Finding codes reported by verify_chain()
SEQ_GAP = "SEQ_GAP"
BAD_PREV_HASH = "BAD_PREV_HASH"
BAD_RECORD_HASH = "BAD_RECORD_HASH"
BAD_HMAC = "BAD_HMAC"
MALFORMED = "MALFORMED"


class CanonicalisationError(ValueError):
    pass


def _check_value(value, path="details"):
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalisationError(f"{path}: keys must be strings")
            _check_value(v, f"{path}.{k}")
        return
    raise CanonicalisationError(f"{path}: unsupported type {type(value).__name__}")


def canonical_json(value):
    """Serialise ``value`` deterministically (sorted keys, compact, ASCII)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def canonical_bytes(seq, event_id, event_type, file_id, version_no, timestamp, details,
                    prev_hash):
    _check_value(details)
    return canonical_json({
        "v": FORMAT_VERSION,
        "seq": seq,
        "event_id": event_id,
        "event_type": event_type,
        "file_id": file_id,
        "version_no": version_no,
        "timestamp": timestamp,
        "details": details,
        "prev_hash": prev_hash,
    }).encode("ascii")


def record_canonical_bytes(record):
    """Canonical bytes of a stored row (``details`` parsed from its JSON column).

    Raises CanonicalisationError if the stored ``details`` text is not exactly
    the canonical JSON that was written, so that even a meaning-preserving
    edit of a stored record (e.g. added whitespace) is reported.
    """
    details = json.loads(record["details"])
    if canonical_json(details) != record["details"]:
        raise CanonicalisationError("stored details are not in canonical form")
    return canonical_bytes(record["seq"], record["event_id"], record["event_type"],
                           record["file_id"], record["version_no"], record["timestamp"],
                           details, record["prev_hash"])


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key, data):
    return hmac_lib.new(key, data, hashlib.sha256).hexdigest()


def tags_equal(expected, stored):
    """Constant-time comparison that also tolerates a tampered, non-string column."""
    return isinstance(stored, str) and hmac_lib.compare_digest(expected, stored)


@dataclass(frozen=True)
class ChainFinding:
    code: str
    seq: int
    message: str


@dataclass
class ChainReport:
    records: int = 0
    head_seq: int = 0
    head_hash: str = GENESIS_HASH
    findings: list = field(default_factory=list)
    used_hmac: bool = True

    @property
    def ok(self):
        return not self.findings

    def bad_seqs(self):
        return {f.seq for f in self.findings}


class AuditLog:
    """Appends and verifies audit records with one HMAC key."""

    def __init__(self, key):
        if not key:
            raise ValueError("an audit key is required")
        self._key = key

    def append(self, conn, event_type, file_id=None, version_no=None, details=None,
               timestamp=None):
        """Append one record. Must be called inside ``db.transaction(conn)``."""
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unknown event type {event_type!r}")
        details = details or {}
        head = db.audit_head(conn)
        seq = head["seq"] + 1 if head else 1
        prev_hash = head["record_hash"] if head else GENESIS_HASH
        event_id = uuid.uuid4().hex
        timestamp = timestamp or db.utc_now()
        data = canonical_bytes(seq, event_id, event_type, file_id, version_no, timestamp,
                               details, prev_hash)
        record = {
            "seq": seq, "event_id": event_id, "event_type": event_type, "file_id": file_id,
            "version_no": version_no, "timestamp": timestamp,
            "details": canonical_json(details), "prev_hash": prev_hash,
            "record_hash": sha256_hex(data), "hmac": hmac_hex(self._key, data),
        }
        db.insert_audit_record(conn, record)
        return record

    def authentic(self, record, use_hmac=True):
        """True if a single record's hash (and, optionally, HMAC) is valid.

        This checks the record in isolation, not its position in the chain.
        """
        try:
            data = record_canonical_bytes(record)
        except (ValueError, TypeError, CanonicalisationError):
            return False
        if sha256_hex(data) != record["record_hash"]:
            return False
        return not use_hmac or tags_equal(hmac_hex(self._key, data), record["hmac"])

    def verify_chain(self, conn, use_hmac=True, start=None):
        """Walk the log in sequence order and report every inconsistency.

        ``use_hmac=False`` verifies the hash chain only; the experiments use it
        to measure what the HMAC adds. ``start=(seq, record_hash)`` verifies only
        the records after ``seq``, linking the first of them to ``record_hash``
        (incremental verification, see app/incremental.py); the caller must
        establish that record ``seq`` itself is still the one it verified.
        """
        start_seq, start_hash = start or (0, GENESIS_HASH)
        report = ChainReport(used_hmac=use_hmac, head_seq=start_seq, head_hash=start_hash)
        expected_seq, prev_hash = start_seq + 1, start_hash
        for record in db.iter_audit_records(conn, after_seq=start_seq if start else None):
            report.records += 1
            seq = record["seq"]
            if seq != expected_seq:
                report.findings.append(ChainFinding(
                    SEQ_GAP, seq, f"Expected record {expected_seq} but found {seq}: "
                                  "records were deleted, inserted or renumbered."))
            if record["prev_hash"] != prev_hash:
                report.findings.append(ChainFinding(
                    BAD_PREV_HASH, seq, "Link to the previous record is broken: the record "
                                        "before it was changed, removed or reordered."))
            try:
                data = record_canonical_bytes(record)
            except (ValueError, TypeError, CanonicalisationError) as exc:
                report.findings.append(ChainFinding(MALFORMED, seq,
                                                    f"Record cannot be parsed: {exc}"))
            else:
                if sha256_hex(data) != record["record_hash"]:
                    report.findings.append(ChainFinding(
                        BAD_RECORD_HASH, seq, "Record content does not match its hash: "
                                              "the record was modified."))
                if use_hmac and not tags_equal(hmac_hex(self._key, data), record["hmac"]):
                    report.findings.append(ChainFinding(
                        BAD_HMAC, seq, "Authentication tag is invalid: the record was "
                                       "modified or forged without the audit key."))
            expected_seq, prev_hash = seq + 1, record["record_hash"]
            report.head_seq, report.head_hash = seq, record["record_hash"]
        return report
