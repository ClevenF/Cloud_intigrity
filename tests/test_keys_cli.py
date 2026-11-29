"""Key management, CLI commands, concurrency and schema migration."""
import io
import os
import sqlite3
import threading

import pytest

from app import create_app, db, keys, services, versioning
from conftest import test_config, upload, uploaded_id


# --- keys --------------------------------------------------------------------

def test_keys_are_created_on_first_start_and_are_distinct(app):
    audit_key = open(app.config["AUDIT_KEY_PATH"]).read()
    checkpoint_key = open(app.config["CHECKPOINT_KEY_PATH"]).read()
    assert len(bytes.fromhex(audit_key)) == 32 and len(bytes.fromhex(checkpoint_key)) == 32
    assert audit_key != checkpoint_key
    assert app.config["AUDIT_KEY"] == bytes.fromhex(audit_key)


def test_keys_survive_restart(tmp_path):
    first = create_app(test_config(tmp_path))
    second = create_app(test_config(tmp_path))
    assert first.config["AUDIT_KEY"] == second.config["AUDIT_KEY"]
    assert first.config["CHECKPOINT_KEY"] == second.config["CHECKPOINT_KEY"]


def test_missing_audit_key_with_existing_records_refuses_to_start(tmp_path):
    app = create_app(test_config(tmp_path))
    uploaded_id(upload(app.test_client()))
    os.remove(app.config["AUDIT_KEY_PATH"])
    with pytest.raises(keys.KeyFileError, match="Restore the key"):
        create_app(test_config(tmp_path))


def test_missing_checkpoint_key_with_existing_checkpoints_refuses_to_start(tmp_path):
    app = create_app(test_config(tmp_path))
    uploaded_id(upload(app.test_client()))
    os.remove(app.config["CHECKPOINT_KEY_PATH"])
    with pytest.raises(keys.KeyFileError):
        create_app(test_config(tmp_path))


def test_key_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "ab" * 32)
    app = create_app(test_config(tmp_path))
    assert app.config["AUDIT_KEY"] == bytes.fromhex("ab" * 32)
    assert not os.path.exists(app.config["AUDIT_KEY_PATH"])


@pytest.mark.parametrize("value", ["zz" * 32, "ab" * 8])
def test_malformed_keys_are_rejected(tmp_path, monkeypatch, value):
    monkeypatch.setenv("AUDIT_HMAC_KEY", value)
    with pytest.raises(keys.KeyFileError):
        create_app(test_config(tmp_path))


def test_settings_can_come_from_prefixed_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("FLASK_CHECKPOINT_INTERVAL", "7")
    assert create_app(test_config(tmp_path)).config["CHECKPOINT_INTERVAL"] == 7


# --- CLI ---------------------------------------------------------------------

def test_cli_check_passes_on_clean_system(app):
    uploaded_id(upload(app.test_client()))
    result = app.test_cli_runner().invoke(args=["check"])
    assert result.exit_code == 0, result.output
    assert "File integrity: OK" in result.output and "Checkpoint verification: OK" in result.output


def test_cli_check_fails_on_tampering(app):
    uploaded_id(upload(app.test_client()))
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("UPDATE versions SET sha256 = ?", ("0" * 64,))
    conn.commit()
    conn.close()
    result = app.test_cli_runner().invoke(args=["check", "--no-files"])
    assert result.exit_code == 1
    assert "REFERENCE_MISMATCH" in result.output


def test_cli_checkpoint(app):
    runner = app.test_cli_runner()
    uploaded_id(upload(app.test_client()))
    assert "already covered" in runner.invoke(args=["checkpoint"]).output


def test_cli_legacy_import_requires_confirmation(app):
    result = app.test_cli_runner().invoke(args=["audit-import-legacy"], input="n\n")
    assert result.exit_code != 0
    result = app.test_cli_runner().invoke(args=["audit-import-legacy", "--yes"])
    assert "Imported 0 version(s)" in result.output


# --- concurrency -------------------------------------------------------------

def test_concurrent_writers_keep_the_chain_valid(app):
    """Separate connections appending at once must not fork or break the chain."""
    errors = []

    def worker(n):
        conn = db.connect(app.config["DATABASE"])
        try:
            svc = services.from_config(app.config, conn)
            for i in range(5):
                versioning.create_file(svc, io.BytesIO(f"{n}-{i}".encode()), f"f{n}.txt")
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    conn = db.connect(app.config["DATABASE"])
    try:
        svc = services.from_config(app.config, conn)
        from app import checks
        report = checks.run_system_check(svc)
        assert report.ok, report.findings
        assert report.audit_records == 6 * 5 * 2
    finally:
        conn.close()


# --- schema migration ----------------------------------------------------------

def _schema(conn):
    tables = {}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                "AND name NOT LIKE 'sqlite_%'"):
        tables[name] = [(c[1], c[2], c[3], c[5]) for c in conn.execute(f"PRAGMA table_info({name})")]
    others = {(t, n) for t, n in conn.execute("SELECT type, name FROM sqlite_master "
                                               "WHERE type IN ('index', 'trigger') "
                                               "AND name NOT LIKE 'sqlite_%'")}
    return tables, others


def test_migrated_schema_matches_fresh_schema(tmp_path):
    from test_migration import PHASE1_SCHEMA
    old = db.connect(str(tmp_path / "old.sqlite3"))
    old.executescript(PHASE1_SCHEMA)
    db.init_db(old)
    fresh = db.connect(str(tmp_path / "new.sqlite3"))
    db.init_db(fresh)
    assert _schema(old) == _schema(fresh)
    old.close()
    fresh.close()
