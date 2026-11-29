"""Independent checkpoints of the audit-log head.

A checkpoint records "at time T the log had N records and record N had hash H".
Checkpoints are written to an append-only JSON-lines file that is kept apart
from the database, and each one is authenticated with a checkpoint key that is
different from the audit key. Each checkpoint also links to the previous
checkpoint's hash.

What checkpoints add to the audit chain
---------------------------------------
* Truncation: if the log is shorter than the latest checkpoint, records were
  removed from its end.
* Rollback: restoring an older copy of the whole database (where every record
  is still validly chained and authenticated) leaves the log behind the
  checkpoints.
* Stolen audit key: an attacker who rewrites history and re-authenticates it
  with the audit key still changes the hash of every checkpointed record from
  the first altered one onwards.

Records appended after the latest checkpoint are not protected by it; the
checkpoint interval bounds how many there can be.

Trust assumption: the checkpoint file and checkpoint key are outside the
attacker's write reach (another machine, write-once storage, a separate
account). The MAC stops forgery and modification of checkpoints, but deleting
the newest checkpoint lines cannot be detected from the file alone; it must be
prevented by the storage itself (append-only or WORM). On a single PC, this
prototype only simulates that separation with a separate directory and key.

This module has no Flask dependency so experiment scripts can call it.
"""
import json
import os
import threading
from dataclasses import dataclass, field

from . import db
from .audit import canonical_json, hmac_hex, sha256_hex, tags_equal

FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64
_FIELDS = ("v", "cp_no", "seq", "record_hash", "created_at", "prev_cp_hash")

# Finding codes
CP_MALFORMED = "CP_MALFORMED"
CP_BAD_HASH = "CP_BAD_HASH"
CP_BAD_MAC = "CP_BAD_MAC"
CP_GAP = "CP_GAP"
CP_BAD_LINK = "CP_BAD_LINK"
CP_SEQ_ORDER = "CP_SEQ_ORDER"
LOG_TRUNCATED = "LOG_TRUNCATED"
CP_RECORD_MISMATCH = "CP_RECORD_MISMATCH"
NO_CHECKPOINT = "NO_CHECKPOINT"
CP_TRUSTED_CHANGED = "CP_TRUSTED_CHANGED"

_locks = {}
_locks_guard = threading.Lock()


def _lock_for(path):
    with _locks_guard:
        return _locks.setdefault(os.path.abspath(path), threading.Lock())


@dataclass(frozen=True)
class CheckpointFinding:
    code: str
    message: str
    cp_no: int = None
    seq: int = None


@dataclass
class CheckpointReport:
    checkpoints: int = 0
    latest_seq: int = 0          # log position covered by the latest valid checkpoint
    unanchored_records: int = 0  # records after the latest checkpoint
    findings: list = field(default_factory=list)
    latest: dict = None          # latest accepted checkpoint: cp_no, cp_hash, seq, offset

    @property
    def ok(self):
        return not self.findings


class CheckpointStore:
    def __init__(self, path, key):
        if not key:
            raise ValueError("a checkpoint key is required")
        self.path = os.path.abspath(path)
        self._key = key

    # --- writing ------------------------------------------------------------

    def append(self, seq, record_hash, created_at=None):
        """Append a checkpoint for log position ``seq`` and return it."""
        with _lock_for(self.path):
            return self._append_locked(seq, record_hash, created_at)

    def _append_locked(self, seq, record_hash, created_at=None):
        last = self.latest()
        body = {
            "v": FORMAT_VERSION,
            "cp_no": last["cp_no"] + 1 if last else 1,
            "seq": seq,
            "record_hash": record_hash,
            "created_at": created_at or db.utc_now(),
            "prev_cp_hash": last["cp_hash"] if last else GENESIS_HASH,
        }
        data = canonical_json(body).encode("ascii")
        checkpoint = {**body, "cp_hash": sha256_hex(data), "mac": hmac_hex(self._key, data)}
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "ab") as fh:
            fh.write(canonical_json(checkpoint).encode("ascii") + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        return checkpoint

    def latest(self):
        """The last checkpoint line, parsed but not verified; None if there is none."""
        line = _last_line(self.path)
        if not line:
            return None
        try:
            value = json.loads(line)
            if isinstance(value, dict) and isinstance(value.get("cp_no"), int):
                return value
        except ValueError:
            pass
        return None  # malformed tail: verification reports it; the next checkpoint restarts its link

    def checkpoint_if_due(self, conn, interval):
        """Checkpoint the log head if at least ``interval`` records are unanchored.

        Reading the head and appending happen while holding the database write
        lock (BEGIN IMMEDIATE), so concurrent writers, even in different
        processes, cannot append checkpoints out of order.
        """
        with db.transaction(conn), _lock_for(self.path):
            head = db.audit_head(conn)
            if head is None:
                return None
            last = self.latest()
            if head["seq"] - (last["seq"] if last else 0) < interval:
                return None
            return self._append_locked(head["seq"], head["record_hash"])

    # --- reading and verifying ----------------------------------------------

    def read_lines(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path, "rb") as fh:
            return [line.rstrip(b"\r\n") for line in fh if line.strip()]

    def lines_from(self, offset=0):
        """Yield ``(offset, line)`` for every non-empty line from byte ``offset``."""
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            while True:
                pos = fh.tell()
                line = fh.readline()
                if not line:
                    return
                if line.strip():
                    yield pos, line.rstrip(b"\r\n")

    def verify(self, conn, interval=1, start=None):
        """Check the checkpoint file itself and compare the audit log against it.

        ``start`` is the latest checkpoint a previous verification accepted
        (``report.latest``: cp_no, cp_hash, seq and byte offset). Only the
        checkpoints after it are then verified, after confirming that it is
        still at the same place with the same hash (incremental verification).
        """
        report = CheckpointReport()
        valid = []
        expected_no, prev_hash, prev_seq = 1, GENESIS_HASH, 0
        lines = self.lines_from(start["offset"] if start else 0)
        if start:
            report.latest = start
            report.latest_seq = start["seq"]
            first = next(lines, None)
            try:
                trusted = json.loads(first[1]) if first else None
            except ValueError:
                trusted = None
            if not isinstance(trusted, dict) or trusted.get("cp_hash") != start["cp_hash"]:
                report.findings.append(CheckpointFinding(
                    CP_TRUSTED_CHANGED, f"Checkpoint {start['cp_no']}, accepted by an earlier "
                                        "verification, is missing or was changed.",
                    cp_no=start["cp_no"]))
                return report
            expected_no, prev_hash, prev_seq = start["cp_no"] + 1, start["cp_hash"], start["seq"]
        for index, (offset, raw) in enumerate(lines, start=expected_no):
            report.checkpoints += 1
            checkpoint, problem = self._parse(raw)
            if problem:
                report.findings.append(CheckpointFinding(problem[0], problem[1], cp_no=index))
                continue
            cp_no, seq = checkpoint["cp_no"], checkpoint["seq"]
            if cp_no != expected_no:
                report.findings.append(CheckpointFinding(
                    CP_GAP, f"Expected checkpoint {expected_no} but found {cp_no}.", cp_no=cp_no))
            if checkpoint["prev_cp_hash"] != prev_hash:
                report.findings.append(CheckpointFinding(
                    CP_BAD_LINK, "Link to the previous checkpoint is broken.", cp_no=cp_no))
            if seq <= prev_seq:
                report.findings.append(CheckpointFinding(
                    CP_SEQ_ORDER, f"Checkpoint covers record {seq}, not after record {prev_seq}.",
                    cp_no=cp_no, seq=seq))
            valid.append(checkpoint)
            report.latest = {"cp_no": cp_no, "cp_hash": checkpoint["cp_hash"], "seq": seq,
                             "offset": offset}
            expected_no, prev_hash, prev_seq = cp_no + 1, checkpoint["cp_hash"], seq

        head = db.audit_head(conn)
        head_seq = head["seq"] if head else 0
        for checkpoint in valid:
            seq = checkpoint["seq"]
            record = db.audit_record(conn, seq)
            if record is None:
                code = LOG_TRUNCATED if seq > head_seq else CP_RECORD_MISMATCH
                report.findings.append(CheckpointFinding(
                    code, f"Checkpoint {checkpoint['cp_no']} covers record {seq}, which is no "
                          f"longer in the log (log ends at record {head_seq}): records were "
                          "truncated or the database was rolled back.",
                    cp_no=checkpoint["cp_no"], seq=seq))
            elif record["record_hash"] != checkpoint["record_hash"]:
                report.findings.append(CheckpointFinding(
                    CP_RECORD_MISMATCH, f"Record {seq} differs from checkpoint "
                                        f"{checkpoint['cp_no']}: the history up to record {seq} "
                                        "was rewritten.",
                    cp_no=checkpoint["cp_no"], seq=seq))
        if start and head_seq < start["seq"]:
            report.findings.append(CheckpointFinding(
                LOG_TRUNCATED, f"Checkpoint {start['cp_no']} covers record {start['seq']}, but "
                               f"the log ends at record {head_seq}.",
                cp_no=start["cp_no"], seq=start["seq"]))
        if valid:
            report.latest_seq = valid[-1]["seq"]
        elif head_seq >= interval and not start:
            report.findings.append(CheckpointFinding(
                NO_CHECKPOINT, f"The log has {head_seq} record(s) but there is no valid "
                               "checkpoint: the checkpoint file is missing or was replaced."))
        report.unanchored_records = max(0, head_seq - report.latest_seq)
        return report

    def _parse(self, raw):
        """Return ``(checkpoint, None)`` or ``(None, (code, message))``."""
        try:
            value = json.loads(raw)
        except ValueError:
            return None, (CP_MALFORMED, "Checkpoint line is not valid JSON.")
        if not isinstance(value, dict) or set(value) != set(_FIELDS) | {"cp_hash", "mac"}:
            return None, (CP_MALFORMED, "Checkpoint line has missing or unexpected fields.")
        if not all(isinstance(value[k], int) and not isinstance(value[k], bool)
                   for k in ("v", "cp_no", "seq")):
            return None, (CP_MALFORMED, "Checkpoint numbers are not integers.")
        body = {k: value[k] for k in _FIELDS}
        data = canonical_json(body).encode("ascii")
        if sha256_hex(data) != value["cp_hash"]:
            return None, (CP_BAD_HASH, "Checkpoint content does not match its hash.")
        if not tags_equal(hmac_hex(self._key, data), value["mac"]):
            return None, (CP_BAD_MAC, "Checkpoint authentication tag is invalid: it was "
                                      "modified or forged without the checkpoint key.")
        return value, None


def _last_line(path, chunk=4096):
    """Return the last non-empty line of a file without reading all of it."""
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        end = fh.tell()
        data = b""
        pos = end
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            lines = data.rstrip(b"\r\n").split(b"\n")
            if len(lines) > 1 or pos == 0:
                last = lines[-1].strip()
                return last.decode("ascii", "replace") if last else None
    return None
