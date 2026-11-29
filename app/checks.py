"""System integrity check: four independent layers, reported separately.

1. File integrity      stored objects vs. reference digests in the database
                       (the Phase 1 baseline mechanism).
2. Metadata integrity  file and version rows in the database vs. the state
                       reconstructed from authentic audit records. Detects
                       substituted reference digests, swapped object IDs,
                       unrecorded deletions and rows added or removed outside
                       the application.
3. Audit integrity     hash chain and HMAC of every audit record.
4. Checkpoints         the checkpoint file itself and the log against it
                       (truncation, rollback, rewrites with a stolen audit key).

The flags ``use_audit``, ``use_hmac`` and ``use_checkpoints`` switch layers
off so that the experiments can evaluate the baseline and each mechanism's
contribution with the same code. The defaults run everything.
"""
import json
import time
from dataclasses import dataclass, field

from . import audit, db
from .integrity import INTACT, verify_object
from .versioning import verify_versions

FILE = "file"
METADATA = "metadata"
AUDIT = "audit"
CHECKPOINT = "checkpoint"
LAYERS = (FILE, METADATA, AUDIT, CHECKPOINT)
LAYER_TITLES = {
    FILE: "File integrity",
    METADATA: "Metadata integrity",
    AUDIT: "Audit-log integrity",
    CHECKPOINT: "Checkpoint verification",
}

# Metadata finding codes
UNAUDITED_FILE = "UNAUDITED_FILE"
UNAUDITED_VERSION = "UNAUDITED_VERSION"
FILE_ROW_REMOVED = "FILE_ROW_REMOVED"
VERSION_ROW_REMOVED = "VERSION_ROW_REMOVED"
FILE_NAME_MISMATCH = "FILE_NAME_MISMATCH"
REFERENCE_MISMATCH = "REFERENCE_MISMATCH"
UNAUDITED_DELETION = "UNAUDITED_DELETION"
DELETION_REVERSED = "DELETION_REVERSED"
UNKNOWN_VERSION_EVENT = "UNKNOWN_VERSION_EVENT"


@dataclass(frozen=True)
class Finding:
    layer: str
    code: str
    message: str
    file_id: str = None
    version_no: int = None
    seq: int = None


@dataclass
class SystemReport:
    options: dict
    findings: list = field(default_factory=list)
    files_checked: int = 0
    versions_checked: int = 0
    audit_records: int = 0
    checkpoints: int = 0
    unanchored_records: int = 0
    duration_ms: float = 0.0
    layer_ms: dict = field(default_factory=dict)
    ran: set = field(default_factory=set)

    @property
    def ok(self):
        return not self.findings

    def by_layer(self, layer):
        return [f for f in self.findings if f.layer == layer]

    def layer_counts(self):
        return {layer: len(self.by_layer(layer)) for layer in LAYERS if layer in self.ran}


def run_system_check(svc, use_audit=True, use_hmac=True, use_checkpoints=True,
                     check_files=True, record=False):
    """Run the selected layers and return a SystemReport.

    With ``record`` the file verification results and a summary event are
    written to the database and audit log (the web interface does this); the
    experiments leave it False so that checking never changes the system.
    """
    options = {"use_audit": use_audit, "use_hmac": use_hmac and use_audit,
               "use_checkpoints": use_checkpoints and use_audit and svc.checkpoints is not None}
    report = SystemReport(options=options)
    start = time.perf_counter()

    if check_files:
        t = time.perf_counter()
        _check_files(svc, report, record)
        report.layer_ms[FILE] = (time.perf_counter() - t) * 1000
        report.ran.add(FILE)

    if use_audit:
        t = time.perf_counter()
        chain = svc.audit.verify_chain(svc.conn, use_hmac=options["use_hmac"])
        report.audit_records = chain.records
        report.findings.extend(Finding(AUDIT, f.code, f.message, seq=f.seq)
                               for f in chain.findings)
        report.layer_ms[AUDIT] = (time.perf_counter() - t) * 1000
        report.ran.add(AUDIT)

        t = time.perf_counter()
        report.findings.extend(check_metadata(svc, use_hmac=options["use_hmac"]))
        report.layer_ms[METADATA] = (time.perf_counter() - t) * 1000
        report.ran.add(METADATA)

    if options["use_checkpoints"]:
        t = time.perf_counter()
        cp = svc.checkpoints.verify(svc.conn, interval=svc.checkpoint_interval)
        report.checkpoints = cp.checkpoints
        report.unanchored_records = cp.unanchored_records
        report.findings.extend(Finding(CHECKPOINT, f.code, f.message, seq=f.seq)
                               for f in cp.findings)
        report.layer_ms[CHECKPOINT] = (time.perf_counter() - t) * 1000
        report.ran.add(CHECKPOINT)

    report.duration_ms = (time.perf_counter() - start) * 1000
    if record:
        with svc.write():
            svc.audit.append(svc.conn, audit.SYSTEM_CHECK, details={
                "ok": report.ok,
                "findings": {layer: count for layer, count in report.layer_counts().items()},
                "versions_checked": report.versions_checked,
            })
    return report


def _check_files(svc, report, record):
    versions = db.live_versions(svc.conn)
    report.files_checked = len({v["file_id"] for v in versions})
    report.versions_checked = len(versions)
    if record:
        results = verify_versions(svc, versions, record=True)
    else:
        results = [(v, verify_object(svc.store.path_for(v["object_id"]), v["sha256"]))
                   for v in versions]
    for version, result in results:
        if result.status != INTACT:
            report.findings.append(Finding(
                FILE, result.status, result.detail,
                file_id=version["file_id"], version_no=version["version_no"]))


# --- metadata integrity ------------------------------------------------------

def expected_state(svc, use_hmac=True, file_id=None):
    """Rebuild files and versions from audit records that are individually authentic.

    Returns ``(files, versions, findings)``: ``files`` maps file ID to name and
    ``versions`` maps ``(file_id, version_no)`` to its audited description.
    Records that fail authentication are skipped here; the chain check reports them.
    """
    files, versions = {}, {}
    findings = replay_records(svc, db.iter_audit_records(svc.conn, file_id), files, versions,
                              use_hmac)
    return files, versions, findings


def replay_records(svc, records, files, versions, use_hmac=True):
    """Apply individually authentic records to ``files`` and ``versions`` in place.

    Returns the findings (deletions of versions no authentic record created).
    """
    findings = []
    for record in records:
        if not svc.audit.authentic(record, use_hmac=use_hmac):
            continue
        details = json.loads(record["details"])
        kind, fid, vno = record["event_type"], record["file_id"], record["version_no"]
        if kind == audit.FILE_CREATED:
            files[fid] = details.get("name")
        elif kind in (audit.VERSION_CREATED, audit.VERSION_RESTORED):
            versions[(fid, vno)] = {**_described(details), "deleted": False}
        elif kind == audit.LEGACY_IMPORT:
            files.setdefault(fid, details.get("name"))
            versions[(fid, vno)] = {**_described(details), "deleted": bool(details.get("deleted"))}
        elif kind == audit.VERSION_DELETED:
            if (fid, vno) in versions:
                versions[(fid, vno)]["deleted"] = True
            else:
                findings.append(Finding(
                    METADATA, UNKNOWN_VERSION_EVENT,
                    f"Audit record {record['seq']} deletes version {vno}, which no authentic "
                    "record created.", fid, vno, record["seq"]))
    return findings


def _described(details):
    return {k: details.get(k) for k in ("object_id", "sha256", "size", "restored_from")}


def check_metadata(svc, use_hmac=True, file_id=None, expected=None):
    """Compare database rows with the audited state; return a list of findings.

    ``expected=(files, versions, findings)`` supplies an already reconstructed
    state (incremental verification) instead of replaying the whole log.
    """
    if expected is None:
        expected = expected_state(svc, use_hmac=use_hmac, file_id=file_id)
    files, versions, findings = expected[0], expected[1], list(expected[2])
    if file_id is None:
        db_files = db.all_files(svc.conn)
        db_versions = db.all_versions(svc.conn)
    else:
        row = db.get_file(svc.conn, file_id)
        db_files = [row] if row else []
        db_versions = svc.conn.execute(
            "SELECT * FROM versions WHERE file_id = ? ORDER BY version_no", (file_id,)).fetchall()

    seen_files = set()
    for row in db_files:
        seen_files.add(row["id"])
        if row["id"] not in files:
            findings.append(Finding(METADATA, UNAUDITED_FILE,
                                    "File exists in the database but no authentic audit "
                                    "record created it.", row["id"]))
        elif files[row["id"]] != row["original_name"]:
            findings.append(Finding(METADATA, FILE_NAME_MISMATCH,
                                    f"File name {row['original_name']!r} differs from the audited "
                                    f"name {files[row['id']]!r}.", row["id"]))
    for fid in files.keys() - seen_files:
        findings.append(Finding(METADATA, FILE_ROW_REMOVED,
                                "An audited file no longer exists in the database.", fid))

    seen_versions = set()
    for row in db_versions:
        key = (row["file_id"], row["version_no"])
        seen_versions.add(key)
        expected = versions.get(key)
        if expected is None:
            findings.append(Finding(METADATA, UNAUDITED_VERSION,
                                    "Version exists in the database but no authentic audit "
                                    "record created it.", *key))
            continue
        actual = {"object_id": row["object_id"], "sha256": row["sha256"],
                  "size": row["size_bytes"], "restored_from": row["restored_from"]}
        changed = [k for k in actual if actual[k] != expected[k]]
        if changed:
            findings.append(Finding(METADATA, REFERENCE_MISMATCH,
                                    "Reference metadata differs from the audit log in: "
                                    f"{', '.join(changed)}. The database was modified outside "
                                    "the application.", *key))
        if row["deleted_at"] and not expected["deleted"]:
            findings.append(Finding(METADATA, UNAUDITED_DELETION,
                                    "Version is marked deleted, but no authentic audit record "
                                    "authorised the deletion.", *key))
        elif expected["deleted"] and not row["deleted_at"]:
            findings.append(Finding(METADATA, DELETION_REVERSED,
                                    "The audit log records this version's deletion, but the "
                                    "database shows it as live.", *key))
    for key in versions.keys() - seen_versions:
        findings.append(Finding(METADATA, VERSION_ROW_REMOVED,
                                "An audited version no longer exists in the database.", *key))
    return findings


def import_unaudited(svc):
    """Record LEGACY_IMPORT events for versions that have no audit record.

    This is an explicit operator decision to trust the current database state
    of those versions (trust on first use). It is never done automatically.
    Returns the number of versions imported.
    """
    _, versions, _ = expected_state(svc)
    names = {row["id"]: row["original_name"] for row in db.all_files(svc.conn)}
    imported = 0
    with svc.write():
        for row in db.all_versions(svc.conn):
            key = (row["file_id"], row["version_no"])
            if key in versions:
                continue
            svc.audit.append(svc.conn, audit.LEGACY_IMPORT, row["file_id"], row["version_no"],
                             details={"name": names.get(row["file_id"]),
                                      "object_id": row["object_id"], "sha256": row["sha256"],
                                      "size": row["size_bytes"],
                                      "restored_from": row["restored_from"],
                                      "deleted": row["deleted_at"] is not None})
            imported += 1
    return imported
