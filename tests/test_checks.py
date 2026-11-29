"""System integrity check: metadata cross-check, layering, recording, legacy import."""
import io
import os

import pytest

from app import audit, checks, db, versioning
from app.checks import (DELETION_REVERSED, FILE_NAME_MISMATCH, FILE_ROW_REMOVED, REFERENCE_MISMATCH,
                        UNAUDITED_DELETION, UNAUDITED_FILE, UNAUDITED_VERSION, VERSION_ROW_REMOVED)


@pytest.fixture
def populated(svc):
    file_id, _ = versioning.create_file(svc, io.BytesIO(b"v1\n"), "a.txt")
    versioning.add_version(svc, file_id, io.BytesIO(b"v2\n"), "a.txt")
    versioning.add_version(svc, file_id, io.BytesIO(b"v3\n"), "a.txt")
    return file_id


def db_write(svc, sql, params=()):
    svc.conn.execute(sql, params)
    svc.conn.commit()


def metadata_codes(svc, **kwargs):
    return {f.code for f in checks.check_metadata(svc, **kwargs)}


def test_clean_system_has_no_findings(svc, populated):
    report = checks.run_system_check(svc)
    assert report.ok, report.findings
    assert report.ran == set(checks.LAYERS)
    assert report.versions_checked == 3 and report.files_checked == 1
    assert report.audit_records == 4  # file_created + 3 version_created


def test_every_operation_is_audited(svc, populated):
    v1 = db.get_version(svc.conn, populated, 1)
    versioning.restore_version(svc, v1)
    versioning.delete_version(svc, db.get_version(svc.conn, populated, 2))
    versioning.verify_versions(svc, db.live_versions(svc.conn, populated))
    kinds = [r["event_type"] for r in db.iter_audit_records(svc.conn)]
    assert kinds == [audit.FILE_CREATED, audit.VERSION_CREATED, audit.VERSION_CREATED,
                     audit.VERSION_CREATED, audit.VERSION_RESTORED, audit.VERSION_DELETED,
                     audit.VERIFICATION, audit.VERIFICATION, audit.VERIFICATION]
    assert checks.run_system_check(svc).ok


def test_reference_digest_substitution_is_detected(svc, populated):
    db_write(svc, "UPDATE versions SET sha256 = ? WHERE file_id = ? AND version_no = 2",
             ("0" * 64, populated))
    findings = checks.check_metadata(svc)
    assert [(f.code, f.version_no) for f in findings] == [(REFERENCE_MISMATCH, 2)]
    assert "sha256" in findings[0].message


def test_object_id_swap_in_database_is_detected(svc, populated):
    rows = db.list_versions(svc.conn, populated)
    db_write(svc, "UPDATE versions SET object_id = ? WHERE id = ?", ("f" * 32, rows[0]["id"]))
    assert metadata_codes(svc) == {REFERENCE_MISMATCH}


def test_unaudited_deletion_and_reversed_deletion(svc, populated):
    db_write(svc, "UPDATE versions SET deleted_at = 'x' WHERE file_id = ? AND version_no = 1",
             (populated,))
    assert metadata_codes(svc) == {UNAUDITED_DELETION}
    db_write(svc, "UPDATE versions SET deleted_at = NULL")
    versioning.delete_version(svc, db.get_version(svc.conn, populated, 2))
    db_write(svc, "UPDATE versions SET deleted_at = NULL WHERE version_no = 2")
    assert metadata_codes(svc) == {DELETION_REVERSED}


def test_rows_added_or_removed_outside_the_app(svc, populated):
    db_write(svc, "INSERT INTO files VALUES (?, 'ghost.txt', 'x')", ("a" * 32,))
    db_write(svc, "INSERT INTO versions (file_id, version_no, object_id, uploaded_name, size_bytes,"
                  " sha256, created_at) VALUES (?, 1, ?, 'g', 1, ?, 'x')",
             ("a" * 32, "b" * 32, "c" * 64))
    assert metadata_codes(svc) == {UNAUDITED_FILE, UNAUDITED_VERSION}
    svc.conn.execute("PRAGMA foreign_keys = OFF")
    db_write(svc, "DELETE FROM versions WHERE file_id = ?", (populated,))
    db_write(svc, "DELETE FROM files WHERE id = ?", (populated,))
    assert {FILE_ROW_REMOVED, VERSION_ROW_REMOVED} <= metadata_codes(svc)


def test_renamed_file_is_detected(svc, populated):
    db_write(svc, "UPDATE files SET original_name = 'renamed.txt'")
    assert metadata_codes(svc) == {FILE_NAME_MISMATCH}


def test_per_file_check_ignores_other_files(svc, populated):
    other, _ = versioning.create_file(svc, io.BytesIO(b"other"), "b.txt")
    db_write(svc, "UPDATE versions SET sha256 = ? WHERE file_id = ?", ("0" * 64, other))
    assert metadata_codes(svc, file_id=populated) == set()
    assert metadata_codes(svc, file_id=other) == {REFERENCE_MISMATCH}


def test_layers_report_separately(svc, populated):
    os.remove(svc.store.path_for(db.get_version(svc.conn, populated, 1)["object_id"]))
    db_write(svc, "UPDATE versions SET sha256 = ? WHERE version_no = 3", ("0" * 64,))
    report = checks.run_system_check(svc)
    assert {f.code for f in report.by_layer(checks.FILE)} == {"MISSING", "MODIFIED"}
    assert {f.code for f in report.by_layer(checks.METADATA)} == {REFERENCE_MISMATCH}
    assert report.by_layer(checks.AUDIT) == [] and report.by_layer(checks.CHECKPOINT) == []


def test_layers_can_be_switched_off(svc, populated):
    db_write(svc, "UPDATE versions SET sha256 = ? WHERE version_no = 3", ("0" * 64,))
    baseline = checks.run_system_check(svc, use_audit=False)
    assert baseline.ran == {checks.FILE}
    assert {f.code for f in baseline.findings} == {"MODIFIED"}  # but blind to *why*
    history_only = checks.run_system_check(svc, check_files=False)
    assert checks.FILE not in history_only.ran


def test_recorded_check_writes_audit_events(svc, populated):
    before = db.count_audit_records(svc.conn)
    report = checks.run_system_check(svc, record=True)
    assert report.ok
    kinds = [r["event_type"] for r in db.iter_audit_records(svc.conn)][before:]
    assert kinds == [audit.VERIFICATION] * 3 + [audit.SYSTEM_CHECK]
    assert checks.run_system_check(svc).ok  # recording keeps the system consistent


def test_unrecorded_check_changes_nothing(svc, populated):
    before = db.count_audit_records(svc.conn)
    checks.run_system_check(svc, record=False)
    assert db.count_audit_records(svc.conn) == before


def test_legacy_import_is_explicit(svc):
    # A version created without going through the audited service (pre-Phase-3 data).
    object_id, size, digest = svc.store.put(io.BytesIO(b"legacy"))
    db_write(svc, "INSERT INTO files VALUES (?, 'old.txt', 'x')", ("d" * 32,))
    db_write(svc, "INSERT INTO versions (file_id, version_no, object_id, uploaded_name, size_bytes,"
                  " sha256, created_at) VALUES (?, 1, ?, 'old.txt', ?, ?, 'x')",
             ("d" * 32, object_id, size, digest))
    assert metadata_codes(svc) == {UNAUDITED_FILE, UNAUDITED_VERSION}
    assert checks.import_unaudited(svc) == 1
    assert checks.run_system_check(svc).ok
    assert checks.import_unaudited(svc) == 0  # idempotent
