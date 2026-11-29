"""Plain-language wording for integrity statuses and findings shown in the web interface.

The finding codes stay the stable, technical identifiers (tests, CLI and
experiments use them); this module only adds wording for people.
"""
from dataclasses import dataclass

from . import audit, checkpoints, checks
from .integrity import ERROR, INTACT, MISSING, MODIFIED


@dataclass(frozen=True)
class Explanation:
    headline: str
    meaning: str
    action: str = ""


NOT_VERIFIED = "NOT VERIFIED"

STATUS = {
    INTACT: "Unchanged since it was saved: the stored content matches its saved fingerprint.",
    MODIFIED: "The stored content was changed: it no longer matches the fingerprint saved at upload.",
    MISSING: "The stored content is gone: it was deleted or moved outside the app.",
    ERROR: "The stored content exists but could not be read, for example because of file permissions.",
    NOT_VERIFIED: "Not checked yet. Click Verify to check it.",
}

_DB = "Someone edited the database directly, outside the app."
_HISTORY = "Treat the history from this entry on as untrustworthy and restore it from a trusted backup."
_UNRECORDED = ("Either it was added behind the app's back, or the history entry that recorded it was "
               "tampered with (see the history layer).")
_CHECKPOINT = "Keep the checkpoint file safe and compare it with a backup."

FINDINGS = {
    # File layer: the stored bytes themselves
    MODIFIED: Explanation(
        "File content was changed",
        "This version no longer matches the fingerprint saved when it was uploaded.",
        "Compare it with another version, or restore an intact one."),
    MISSING: Explanation(
        "File was deleted",
        "This version's stored content is gone, and no authorised deletion was recorded.",
        "Restore an intact version or recover it from a backup."),
    ERROR: Explanation(
        "File could not be read",
        "The stored content exists but the app could not open it.",
        "Check the storage folder's permissions, then verify again."),
    # Metadata layer: database rows compared with the signed history
    checks.REFERENCE_MISMATCH: Explanation(
        "Saved fingerprint was replaced",
        "The fingerprint, size or storage location in the database differs from what the "
        "signed history recorded. This is how an attacker hides a changed file.",
        "Do not trust this version. " + _DB),
    checks.UNAUDITED_FILE: Explanation(
        "File has no valid upload record",
        "The file is in the database, but no valid entry in the signed history records its upload.",
        _UNRECORDED),
    checks.UNAUDITED_VERSION: Explanation(
        "Version has no valid upload record",
        "The version is in the database, but no valid entry in the signed history records its upload.",
        _UNRECORDED),
    checks.FILE_ROW_REMOVED: Explanation(
        "File record was removed",
        "The signed history says this file exists, but its database entry was deleted.",
        _DB),
    checks.VERSION_ROW_REMOVED: Explanation(
        "Version record was removed",
        "The signed history says this version exists, but its database entry was deleted.",
        _DB),
    checks.FILE_NAME_MISMATCH: Explanation(
        "File name was changed",
        "The name in the database differs from the name in the signed history.",
        _DB),
    checks.UNAUDITED_DELETION: Explanation(
        "Deletion was faked",
        "The version is marked as deleted, but no authorised deletion was ever recorded. "
        "This can hide a file that was removed on purpose.",
        _DB),
    checks.DELETION_REVERSED: Explanation(
        "Deleted version came back",
        "The signed history records this version's deletion, but the database shows it as live.",
        _DB),
    checks.UNKNOWN_VERSION_EVENT: Explanation(
        "History mentions an unknown version",
        "A history entry deletes a version that the history never recorded as created.",
        _HISTORY),
    # Audit layer: the signed history itself
    audit.SEQ_GAP: Explanation(
        "History entries are missing or extra",
        "The entry numbers skip or jump: entries were deleted, inserted or renumbered.",
        _HISTORY),
    audit.BAD_PREV_HASH: Explanation(
        "History chain is broken",
        "This entry no longer links to the one before it: an earlier entry was changed, "
        "removed or moved.",
        _HISTORY),
    audit.BAD_RECORD_HASH: Explanation(
        "History entry was edited",
        "The entry's content no longer matches its own fingerprint.",
        _HISTORY),
    audit.BAD_HMAC: Explanation(
        "History entry has an invalid signature",
        "The entry was changed or forged by someone who does not have the secret audit key.",
        _HISTORY),
    audit.MALFORMED: Explanation(
        "History entry is damaged",
        "The entry cannot be read at all: it was corrupted or edited by hand.",
        _HISTORY),
    # Checkpoint layer: signed receipts kept outside the database
    checkpoints.LOG_TRUNCATED: Explanation(
        "Recent history was deleted or rolled back",
        "A checkpoint proves the history once reached a later entry, but those entries are "
        "gone. Recent entries were deleted or an old copy of the database was restored.",
        "Recover the database from a trusted backup and find out who restored it."),
    checkpoints.CP_RECORD_MISMATCH: Explanation(
        "History was rewritten",
        "A history entry differs from what its checkpoint recorded, so the history up to "
        "that point was rewritten.",
        _HISTORY),
    checkpoints.NO_CHECKPOINT: Explanation(
        "Checkpoints are missing",
        "The history has entries but there are no valid checkpoints: the checkpoint file was "
        "deleted or replaced.",
        _CHECKPOINT),
    checkpoints.CP_MALFORMED: Explanation(
        "Checkpoint is damaged",
        "A checkpoint cannot be read: it was corrupted or edited by hand.",
        _CHECKPOINT),
    checkpoints.CP_BAD_HASH: Explanation(
        "Checkpoint was edited",
        "A checkpoint's content no longer matches its own fingerprint.",
        _CHECKPOINT),
    checkpoints.CP_BAD_MAC: Explanation(
        "Checkpoint has an invalid signature",
        "A checkpoint was changed or forged by someone without the checkpoint key.",
        _CHECKPOINT),
    checkpoints.CP_GAP: Explanation(
        "Checkpoints are missing or extra",
        "The checkpoint numbers skip or jump: checkpoints were deleted or inserted.",
        _CHECKPOINT),
    checkpoints.CP_BAD_LINK: Explanation(
        "Checkpoint chain is broken",
        "A checkpoint no longer links to the one before it.",
        _CHECKPOINT),
    checkpoints.CP_SEQ_ORDER: Explanation(
        "Checkpoints are out of order",
        "A checkpoint covers an earlier history entry than the checkpoint before it.",
        _CHECKPOINT),
}

LAYER_SUMMARY = {
    checks.FILE: "Files",
    checks.METADATA: "Database records",
    checks.AUDIT: "History",
    checks.CHECKPOINT: "Checkpoints",
}


def finding(code, message=""):
    """Explanation for a finding code; unknown codes fall back to the technical message."""
    return FINDINGS.get(code) or Explanation(code, message)


def status(code):
    return STATUS.get(code or NOT_VERIFIED, "")
