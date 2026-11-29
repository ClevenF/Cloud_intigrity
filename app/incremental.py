"""Incremental verification of the history layers.

A full system check replays the whole audit log, so its cost grows with the
log. An incremental check continues from the state a previous check accepted
and processes only what was added since:

* audit chain   records after the last verified record, linked to its hash;
* metadata      the expected files and versions, rebuilt from the log up to the
                last verified record, are kept and updated with the new
                authentic records, then compared with the database rows;
* checkpoints   only checkpoints after the last accepted one, linked to it.

Two cheap checks protect the verified prefix: the last verified record must
still be in the log with the same hash, and the number of records up to it
must be unchanged. Together with the cached expected state they detect every
rewrite, rollback, truncation, insertion or deletion of verified history, and
every change to file metadata. They do not recompute the hashes of older
records, so an in-place edit of an old record that leaves its stored hash and
position unchanged (for example a naive edit of its details) is found only
by a full check or, with some probability, by re-verifying a random sample
of old records (``sample``). The same holds for altering a checkpoint older
than the last accepted one. Such edits change no file, reference or
checkpointed hash; run a full check periodically to cover them.

Trust assumption: the VerifierState must be kept where the attacker cannot
change it, like the checkpoint store and the checkpoint key. A state of
``VerifierState()`` (empty) makes the incremental check a full check.
"""
import copy
import random
import time
from dataclasses import dataclass, field

from . import db
from .audit import GENESIS_HASH
from .checks import (AUDIT, CHECKPOINT, FILE, METADATA, Finding, SystemReport, _check_files,
                     check_metadata, replay_records)

TRUSTED_RECORD_CHANGED = "TRUSTED_RECORD_CHANGED"
RECORD_COUNT_CHANGED = "RECORD_COUNT_CHANGED"
SAMPLED_RECORD_INVALID = "SAMPLED_RECORD_INVALID"


@dataclass
class VerifierState:
    seq: int = 0                      # last verified audit record
    record_hash: str = GENESIS_HASH
    checkpoint: dict = None           # last accepted checkpoint (CheckpointReport.latest)
    files: dict = field(default_factory=dict)      # expected state up to ``seq``
    versions: dict = field(default_factory=dict)

    def to_json(self):
        return {"seq": self.seq, "record_hash": self.record_hash, "checkpoint": self.checkpoint,
                "files": self.files,
                "versions": [[fid, vno, v] for (fid, vno), v in sorted(self.versions.items())]}

    @classmethod
    def from_json(cls, data):
        return cls(data["seq"], data["record_hash"], data["checkpoint"], dict(data["files"]),
                   {(fid, vno): v for fid, vno, v in data["versions"]})


def check(svc, state, use_hmac=True, check_files=True, sample=0, rng=None):
    """Verify what changed since ``state``; return ``(SystemReport, new_state)``.

    ``sample`` re-verifies that many randomly chosen records of the verified
    prefix (hash, HMAC and link to the previous record), which detects in-place
    edits of old records with probability about 1 - (1 - m/N)^sample for m
    edited records out of N. The new state advances to the current log head
    only if the check found nothing; otherwise the previous state is returned.
    """
    conn = svc.conn
    report = SystemReport(options={"use_audit": True, "use_hmac": use_hmac,
                                   "use_checkpoints": svc.checkpoints is not None,
                                   "incremental_from": state.seq})
    start = time.perf_counter()
    if check_files:
        t = time.perf_counter()
        _check_files(svc, report, record=False)
        report.layer_ms[FILE] = (time.perf_counter() - t) * 1000
        report.ran.add(FILE)

    # Audit chain: the verified prefix is unchanged, then the new records.
    t = time.perf_counter()
    if state.seq:
        row = db.audit_record(conn, state.seq)
        if row is None or row["record_hash"] != state.record_hash:
            report.findings.append(Finding(
                AUDIT, TRUSTED_RECORD_CHANGED,
                f"Record {state.seq}, verified earlier, is missing or has a different hash: "
                "the history was rewritten, rolled back or truncated.", seq=state.seq))
        count = db.count_audit_records_upto(conn, state.seq)
        if count != state.seq:
            report.findings.append(Finding(
                AUDIT, RECORD_COUNT_CHANGED,
                f"{count} records are numbered up to {state.seq}, which was verified with "
                f"{state.seq}: records were inserted into or deleted from verified history.",
                seq=state.seq))
        if sample:
            rng = rng or random.SystemRandom()
            for seq in sorted(rng.sample(range(1, state.seq + 1), min(sample, state.seq))):
                _check_sampled(svc, seq, use_hmac, report)
    chain =svc.audit.verify_chain(conn, use_hmac=use_hmac, start=(state.seq, state.record_hash))
    report.audit_records = chain.records
    report.findings.extend(Finding(AUDIT, f.code, f.message, seq=f.seq) for f in chain.findings)
    report.layer_ms[AUDIT] = (time.perf_counter() - t) * 1000
    report.ran.add(AUDIT)

    # Metadata: cached expected state plus the new authentic records.
    t = time.perf_counter()
    files, versions = copy.deepcopy(state.files), copy.deepcopy(state.versions)
    replayed = replay_records(svc, db.iter_audit_records(conn, after_seq=state.seq), files,
                              versions, use_hmac)
    report.findings.extend(check_metadata(svc, use_hmac, expected=(files, versions, replayed)))
    report.layer_ms[METADATA] = (time.perf_counter() - t) * 1000
    report.ran.add(METADATA)

    checkpoint = state.checkpoint
    if svc.checkpoints is not None:
        t = time.perf_counter()
        cp = svc.checkpoints.verify(conn, interval=svc.checkpoint_interval, start=state.checkpoint)
        report.checkpoints = cp.checkpoints
        report.unanchored_records = cp.unanchored_records
        report.findings.extend(Finding(CHECKPOINT, f.code, f.message, seq=f.seq)
                               for f in cp.findings)
        checkpoint = cp.latest
        report.layer_ms[CHECKPOINT] = (time.perf_counter() - t) * 1000
        report.ran.add(CHECKPOINT)

    report.duration_ms = (time.perf_counter() - start) * 1000
    if report.findings:
        return report, state
    return report, VerifierState(chain.head_seq, chain.head_hash, checkpoint, files, versions)


def _check_sampled(svc, seq, use_hmac, report):
    record = db.audit_record(svc.conn, seq)
    previous = db.audit_record(svc.conn, seq - 1) if seq > 1 else None
    expected_prev = previous["record_hash"] if previous else GENESIS_HASH
    if (record is None or not svc.audit.authentic(record, use_hmac=use_hmac)
            or record["prev_hash"] != expected_prev):
        report.findings.append(Finding(
            AUDIT, SAMPLED_RECORD_INVALID,
            f"Re-verified record {seq} of verified history is missing, altered or out of "
            "place.", seq=seq))
