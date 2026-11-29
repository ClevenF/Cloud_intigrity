"""Phase 8: audit, system-check, checkpoint, security-event and results pages."""
import json
import os
import sqlite3

from app import db
from conftest import upload, uploaded_id


def tamper(app, sql, params=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def test_navigation_links_every_page(client):
    page = client.get("/").data
    for path in (b'href="/integrity"', b'href="/audit"', b'href="/checkpoints"',
                 b'href="/security"', b'href="/results"'):
        assert path in page


def test_audit_page_shows_verified_chain(client):
    uploaded_id(upload(client))
    page = client.get("/audit")
    assert page.status_code == 200
    assert b"Chain verified:</strong> 2 record(s)" in page.data
    assert b"file_created" in page.data and b"version_created" in page.data


def test_audit_page_flags_tampered_record(app, client):
    uploaded_id(upload(client))
    tamper(app, "UPDATE audit_log SET details = ? WHERE seq = 1", ('{"name":"other.txt"}',))
    page = client.get("/audit").data
    assert b"Audit-log integrity failure" in page
    assert b"BAD_RECORD_HASH" in page and b"table-danger" in page


def test_audit_page_filters_and_pages(client):
    file_id = uploaded_id(upload(client))
    for _ in range(30):
        client.post(f"/files/{file_id}/verify")
    page = client.get("/audit?type=verification").data
    assert b"30 record(s)" in page and b"Page 1 of 1" not in page
    assert b"file_created" not in page.split(b"<tbody>")[1]
    assert client.get("/audit?type=verification&page=2").status_code == 200
    assert client.get("/audit?type=bogus").status_code == 200  # unknown filter ignored


def test_file_page_shows_metadata_status_and_trail(app, client):
    file_id = uploaded_id(upload(client))
    page = client.get(f"/files/{file_id}").data
    assert b"Metadata integrity: every version" in page
    assert b"Audit trail for this file" in page
    tamper(app, "UPDATE versions SET sha256 = ?", ("0" * 64,))
    page = client.get(f"/files/{file_id}").data
    assert b"Metadata integrity: 1 finding(s)" in page and b"REFERENCE_MISMATCH" in page


def test_verify_reports_metadata_failures_separately(app, client):
    file_id = uploaded_id(upload(client, b"original"))
    path = os.path.join(app.config["STORAGE_DIR"], os.listdir(app.config["STORAGE_DIR"])[0])
    with open(path, "wb") as fh:
        fh.write(b"forged")
    import hashlib
    tamper(app, "UPDATE versions SET sha256 = ?, size_bytes = 6",
           (hashlib.sha256(b"forged").hexdigest(),))
    page = client.post(f"/files/{file_id}/verify", follow_redirects=True).data
    assert b"1 INTACT" in page  # the baseline check alone is fooled...
    assert b"Metadata integrity: " in page and b"REFERENCE_MISMATCH" in page  # ...this is not


def test_system_check_page_runs_all_layers(client):
    uploaded_id(upload(client))
    assert b"Run full system check" in client.get("/integrity").data
    page = client.post("/integrity").data
    assert b"No problems found." in page
    for title in (b"File integrity", b"Metadata integrity", b"Audit-log integrity",
                  b"Checkpoint verification"):
        assert title in page
    assert b"Recent system checks" in page and b">OK<" in page


def test_system_check_page_reports_problems_by_layer(app, client):
    uploaded_id(upload(client))
    tamper(app, "DELETE FROM audit_log WHERE seq = 1")
    page = client.post("/integrity", data={"skip_files": "1"}).data
    assert b"problem(s) found" in page
    assert b"SEQ_GAP" in page and b"UNAUDITED_FILE" in page
    assert b"SKIPPED" in page  # file layer was skipped on request
    security = client.get("/security").data
    assert b"system_check" in security and b"ok=False" in security


def test_checkpoints_page_and_manual_checkpoint(client):
    uploaded_id(upload(client))
    page = client.get("/checkpoints").data
    assert b"Checkpoints verified:" in page and b"1 checkpoint(s)" in page
    resp = client.post("/checkpoints", follow_redirects=True)
    assert b"already covered by a checkpoint" in resp.data


def test_checkpoints_page_reports_tampering(app, client):
    uploaded_id(upload(client))
    path = app.config["CHECKPOINT_PATH"]
    with open(path, "ab") as fh:
        fh.write(b"garbage\n")
    page = client.get("/checkpoints").data
    assert b"Checkpoint verification failed" in page and b"CP_MALFORMED" in page
    assert b"Malformed line" in page


def test_checkpoints_page_when_disabled(tmp_path):
    from app import create_app
    from conftest import test_config
    app = create_app(test_config(tmp_path, CHECKPOINTS_ENABLED=False))
    client = app.test_client()
    assert b"Checkpoints are disabled" in client.get("/checkpoints").data
    assert client.post("/checkpoints").status_code == 400


def test_security_page_lists_violations(app, client):
    file_id = uploaded_id(upload(client))
    os.remove(os.path.join(app.config["STORAGE_DIR"], os.listdir(app.config["STORAGE_DIR"])[0]))
    client.post(f"/files/{file_id}/verify")
    page = client.get("/security").data
    assert b"integrity_violation" in page and b"MISSING" in page and b"report.txt" in page


def test_results_page_without_results(client):
    assert b"No results yet" in client.get("/results").data


def test_results_page_renders_tables_and_figures(app, client):
    results = app.config["RESULTS_DIR"]
    os.makedirs(os.path.join(results, "tables"))
    os.makedirs(os.path.join(results, "figures"))
    with open(os.path.join(results, "tables", "detection_rates.csv"), "w", encoding="utf-8") as fh:
        fh.write("attack,B0\nflip_byte,100%\n")
    with open(os.path.join(results, "figures", "latency.png"), "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n")
    with open(os.path.join(results, "environment.json"), "w", encoding="utf-8") as fh:
        json.dump({"python": "3.x"}, fh)
    page = client.get("/results").data
    assert b"detection rates" in page and b"flip_byte" in page
    assert b'src="/results/figures/latency.png"' in page and b"3.x" in page
    assert client.get("/results/figures/latency.png").status_code == 200


def test_results_figure_route_rejects_unsafe_names(client):
    for name in ("..%2Fsecret.png", "notes.txt", "UPPER.png", "a b.png"):
        assert client.get(f"/results/figures/{name}").status_code == 404


def test_new_forms_carry_csrf_tokens(app, client):
    app.config["CSRF_ENABLED"] = True
    for path in ("/integrity", "/checkpoints"):
        assert b'name="csrf_token"' in client.get(path).data
    assert client.post("/integrity").status_code == 400
    assert client.post("/checkpoints").status_code == 400


def test_ui_operations_keep_the_system_consistent(app, client, conn):
    """Every UI action leaves a system that passes the full check."""
    file_id = uploaded_id(upload(client, b"one\n"))
    for content in (b"two\n", b"three\n"):
        client.post(f"/files/{file_id}/versions", data={"file": (__import__("io").BytesIO(content), "r.txt")},
                    content_type="multipart/form-data")
    client.post(f"/files/{file_id}/versions/1/restore")
    client.post(f"/files/{file_id}/versions/2/delete")
    client.post(f"/files/{file_id}/verify")
    client.post("/verify-all")
    client.post("/checkpoints")
    assert b"No problems found." in client.post("/integrity").data
    assert db.count_audit_records(conn) > 8
