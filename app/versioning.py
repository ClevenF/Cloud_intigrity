"""Version management: create, append, restore, delete, verify and compare versions.

Every function takes a ``Services`` object (app/services.py), so the same code
serves the web routes and the experiment scripts. Versions are append-only:
an update or a restore always creates a new version, and an authorised
deletion keeps the version's metadata and only removes its bytes.

Each state change is written together with its audit record in one database
transaction. The audit record carries the version's reference digest, size and
object ID, which is what later lets the integrity check detect an attacker who
replaces both a stored object and its reference digest in the database.
"""
import hashlib
from collections import Counter

from . import audit, db
from .diffing import TEXT_DIFF_MAX_BYTES, binary_comparison, compare_bytes
from .integrity import ERROR, HASH_ALGORITHM, INTACT, MISSING, MODIFIED, verify_object
from .storage import new_id

# Order in which statuses dominate a file's overall status (worst first).
STATUS_SEVERITY = (MODIFIED, MISSING, ERROR)


class VersioningError(Exception):
    """A request that cannot be carried out; the message is safe to show to users."""
    category = "danger"


class IdenticalContentError(VersioningError):
    category = "info"


class VersionStateError(VersioningError):
    pass


class SourceIntegrityError(VersioningError):
    """A version's stored bytes no longer match its reference digest."""


def version_details(version):
    """The audited description of a version (minimised: no names or timestamps)."""
    return {
        "object_id": version["object_id"],
        "sha256": version["sha256"],
        "size": version["size_bytes"],
        "restored_from": version["restored_from"],
    }


def create_file(svc, stream, name):
    """Store a new file as version 1. Returns ``(file_id, version_row)``."""
    object_id, size, digest = svc.store.put(stream)
    file_id = new_id()
    now = db.utc_now()
    try:
        with svc.write():
            db.insert_file(svc.conn, file_id, name, now)
            version = db.insert_version(svc.conn, file_id, object_id, name, size, digest, now)
            svc.audit.append(svc.conn, audit.FILE_CREATED, file_id, details={"name": name})
            svc.audit.append(svc.conn, audit.VERSION_CREATED, file_id, 1,
                             details=version_details(version))
    except Exception:
        svc.store.delete(object_id)  # never leave an object without a reference digest
        raise
    return file_id, version


def add_version(svc, file_id, stream, name):
    """Append uploaded content as the next version. Returns the new version row."""
    object_id, size, digest = svc.store.put(stream)
    try:
        with svc.write():
            current = db.current_version(svc.conn, file_id)
            if current["sha256"] == digest:
                raise IdenticalContentError(
                    f"The upload is identical to version {current['version_no']}; "
                    "no new version was created.")
            version = db.insert_version(svc.conn, file_id, object_id, name, size, digest,
                                        db.utc_now())
            svc.audit.append(svc.conn, audit.VERSION_CREATED, file_id, version["version_no"],
                             details=version_details(version))
    except Exception:
        svc.store.delete(object_id)
        raise
    return version


def restore_version(svc, version):
    """Create a new version whose content is a verified copy of ``version``.

    The copy is hashed while it is written and must match the source version's
    reference digest; otherwise tampered bytes would be re-certified as a new,
    apparently authorised version. A refused restore is recorded as an
    integrity violation.
    """
    _require_live(version, "restored")
    file_id, version_no = version["file_id"], version["version_no"]
    current = db.current_version(svc.conn, file_id)
    if version_no == current["version_no"]:
        raise VersionStateError(f"Version {version_no} is already the current version.")
    if version["sha256"] == current["sha256"]:
        raise IdenticalContentError(
            f"Version {version_no} has the same content as the current version "
            f"{current['version_no']}; no new version was created.")

    source = svc.store.path_for(version["object_id"])
    try:
        with open(source, "rb") as fh:
            object_id, size, digest = svc.store.put(fh)
    except FileNotFoundError:
        _record_violation(svc, version, MISSING, "restore")
        raise SourceIntegrityError(
            f"Cannot restore version {version_no}: its stored object is MISSING.")
    except OSError as exc:
        _record_violation(svc, version, ERROR, "restore")
        raise SourceIntegrityError(f"Cannot restore version {version_no}: {exc.strerror or exc}.")
    if digest != version["sha256"]:
        svc.store.delete(object_id)
        _record_violation(svc, version, MODIFIED, "restore", observed_sha256=digest)
        raise SourceIntegrityError(
            f"Cannot restore version {version_no}: its stored object is MODIFIED "
            "(digest does not match the reference).")
    try:
        with svc.write():
            new = db.insert_version(svc.conn, file_id, object_id, version["uploaded_name"],
                                    size, digest, db.utc_now(), restored_from=version_no)
            svc.audit.append(svc.conn, audit.VERSION_RESTORED, file_id, new["version_no"],
                             details=version_details(new))
    except Exception:
        svc.store.delete(object_id)
        raise
    return new


def delete_version(svc, version):
    """Authorised deletion of a non-current version: remove its bytes, keep its record."""
    _require_live(version, "deleted")
    with svc.write():
        current = db.current_version(svc.conn, version["file_id"])
        if version["version_no"] == current["version_no"]:
            raise VersionStateError(
                "The current version cannot be deleted. Upload or restore another version first.")
        # Record the deletion first: if removing the object then fails, the leftover
        # object is harmless, whereas the reverse order would look like tampering.
        db.mark_version_deleted(svc.conn, version["id"], db.utc_now())
        svc.audit.append(svc.conn, audit.VERSION_DELETED, version["file_id"],
                         version["version_no"], details={"object_id": version["object_id"]})
    svc.store.delete(version["object_id"])


def verify_versions(svc, versions, record=True):
    """Verify each version against its reference digest.

    Hashing happens before the write transaction so that large files do not
    hold the database lock. With ``record`` the results are stored in the
    verifications table and the audit log. Returns ``[(version_row, result)]``.
    """
    results = [(v, verify_object(svc.store.path_for(v["object_id"]), v["sha256"]))
               for v in versions]
    if record and results:
        with svc.write():
            for version, result in results:
                db.insert_verification(svc.conn, version, result, db.utc_now())
                event = audit.VERIFICATION if result.status == INTACT else audit.INTEGRITY_VIOLATION
                details = {"status": result.status, "action": "verify"}
                if result.observed_sha256 and result.status != INTACT:
                    details["observed_sha256"] = result.observed_sha256
                svc.audit.append(svc.conn, event, version["file_id"], version["version_no"],
                                 details=details)
    return results


def _record_violation(svc, version, status, action, observed_sha256=None):
    details = {"status": status, "action": action}
    if observed_sha256:
        details["observed_sha256"] = observed_sha256
    with svc.write():
        svc.audit.append(svc.conn, audit.INTEGRITY_VIOLATION, version["file_id"],
                         version["version_no"], details=details)


def summarise(results):
    """Return ``(counts, text)`` for a list of verification results."""
    counts = Counter(result.status for _, result in results)
    text = ", ".join(f"{counts[s]} {s}" for s in (INTACT, MODIFIED, MISSING, ERROR) if counts[s])
    return counts, text


def overall_status(statuses):
    """Combine the latest status of each live version into one status for the file.

    Any problem dominates; otherwise the file is INTACT only if every live
    version has been verified (``None`` means at least one is unverified).
    """
    for status in STATUS_SEVERITY:
        if status in statuses:
            return status
    if not statuses or None in statuses:
        return None
    return INTACT


def file_statuses(conn):
    """Map each file ID to its overall status across its live versions."""
    by_file = {}
    for version in db.live_versions(conn):
        by_file.setdefault(version["file_id"], []).append(version["last_status"])
    return {file_id: overall_status(statuses) for file_id, statuses in by_file.items()}


def compare_versions(store, old, new, max_bytes=TEXT_DIFF_MAX_BYTES):
    """Compare two live versions after confirming both are intact. Returns a Comparison."""
    _require_live(old, "compared")
    _require_live(new, "compared")
    if old["size_bytes"] > max_bytes or new["size_bytes"] > max_bytes:
        for version in (old, new):
            _require_intact(store, version)
        return binary_comparison(
            old["sha256"] == new["sha256"],
            f"Larger than the {max_bytes // 1024} KiB text-diff limit: compared as whole files.")
    return compare_bytes(_read_verified(store, old), _read_verified(store, new))


def _read_verified(store, version):
    """Read a version's bytes and check them against its reference digest.

    The digest is computed over exactly the bytes that will be compared, so a
    change made between checking and reading cannot slip through.
    """
    _require_intact(store, version)
    with open(store.path_for(version["object_id"]), "rb") as fh:
        data = fh.read()
    if hashlib.new(HASH_ALGORITHM, data).hexdigest() != version["sha256"]:
        raise SourceIntegrityError(
            f"Version {version['version_no']} changed while it was being read: MODIFIED.")
    return data


def _require_intact(store, version):
    result = verify_object(store.path_for(version["object_id"]), version["sha256"])
    if result.status != INTACT:
        raise SourceIntegrityError(
            f"Version {version['version_no']} is {result.status}: {result.detail} "
            "It cannot be compared until the problem is resolved.")


def _require_live(version, action):
    if version["deleted_at"]:
        raise VersionStateError(
            f"Version {version['version_no']} was deleted and cannot be {action}.")
