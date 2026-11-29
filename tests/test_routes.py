"""End-to-end tests through the Flask test client.

Covers the Phase 1 cases: unchanged, modified and deleted files, invalid
upload requests and unknown file identifiers.
"""
import hashlib
import io
import os

from app import db
from conftest import upload, uploaded_id

CONTENT = b"quarterly figures: 42\n"


def object_path(app, file_id, version_no=1):
    """Path of the stored object holding one version of a file."""
    conn = db.connect(app.config["DATABASE"])
    try:
        object_id = db.get_version(conn, file_id, version_no)["object_id"]
    finally:
        conn.close()
    return os.path.join(app.config["STORAGE_DIR"], object_id)


def verify(client, file_id):
    return client.post(f"/files/{file_id}/verify", follow_redirects=True)


def latest_status(conn, file_id):
    return db.list_verifications(conn, file_id, limit=1)[0]["status"]


# --- upload ----------------------------------------------------------------

def test_upload_stores_object_and_reference_digest(app, client, conn):
    file_id = uploaded_id(upload(client, CONTENT))
    assert db.get_file(conn, file_id)["original_name"] == "report.txt"
    version = db.current_version(conn, file_id)
    assert version["version_no"] == 1
    assert version["size_bytes"] == len(CONTENT)
    assert version["sha256"] == hashlib.sha256(CONTENT).hexdigest()
    with open(object_path(app, file_id), "rb") as fh:
        assert fh.read() == CONTENT


def test_uploaded_file_appears_in_listing(client):
    file_id = uploaded_id(upload(client, CONTENT))
    page = client.get("/")
    assert page.status_code == 200
    assert b"report.txt" in page.data
    assert file_id[:8].encode() in page.data
    assert b"NOT VERIFIED" in page.data


def test_user_filename_is_never_used_as_a_path(app, client, conn):
    file_id = uploaded_id(upload(client, CONTENT, filename="../../evil.txt"))
    assert db.get_file(conn, file_id)["original_name"] == "evil.txt"
    assert os.listdir(app.config["STORAGE_DIR"]) == [db.current_version(conn, file_id)["object_id"]]


# --- invalid upload requests -----------------------------------------------

def test_upload_without_file_field_is_rejected(app, client, conn):
    resp = client.post("/upload", data={}, content_type="multipart/form-data")
    assert resp.status_code == 400
    assert b"no file field" in resp.data
    assert db.list_files(conn) == []


def test_upload_with_no_file_selected_is_rejected(client, conn):
    resp = upload(client, b"", filename="")
    assert resp.status_code == 400
    assert b"No file selected" in resp.data
    assert db.list_files(conn) == []


def test_upload_with_unusable_filename_is_rejected(app, client, conn):
    resp = upload(client, CONTENT, filename="../..")
    assert resp.status_code == 400
    assert b"file name is not valid" in resp.data
    assert db.list_files(conn) == []
    assert os.listdir(app.config["STORAGE_DIR"]) == []


def test_empty_upload_is_rejected(app, client, conn):
    resp = upload(client, b"", filename="empty.txt")
    assert resp.status_code == 400
    assert b"Empty files cannot be stored" in resp.data
    assert db.list_files(conn) == []
    assert os.listdir(app.config["STORAGE_DIR"]) == []


def test_oversized_upload_is_rejected(app, client, conn):
    app.config["MAX_CONTENT_LENGTH"] = 1024
    resp = upload(client, b"x" * 4096, filename="big.bin")
    assert resp.status_code == 413
    assert db.list_files(conn) == []


def test_upload_rejects_get(client):
    assert client.get("/upload").status_code == 405


# --- verification ----------------------------------------------------------

def test_unchanged_file_verifies_intact(client, conn):
    file_id = uploaded_id(upload(client, CONTENT))
    resp = verify(client, file_id)
    assert resp.status_code == 200
    assert b"INTACT" in resp.data
    assert latest_status(conn, file_id) == "INTACT"


def test_modified_file_is_detected(app, client, conn):
    file_id = uploaded_id(upload(client, CONTENT))
    with open(object_path(app, file_id), "r+b") as fh:  # same-size tampering
        fh.write(b"Q")
    resp = verify(client, file_id)
    assert b"MODIFIED" in resp.data
    row = db.list_verifications(conn, file_id, limit=1)[0]
    assert row["status"] == "MODIFIED"
    assert row["expected_sha256"] == hashlib.sha256(CONTENT).hexdigest()
    assert row["observed_sha256"] != row["expected_sha256"]


def test_deleted_file_is_reported_missing(app, client, conn):
    file_id = uploaded_id(upload(client, CONTENT))
    os.remove(object_path(app, file_id))
    resp = verify(client, file_id)
    assert b"MISSING" in resp.data
    assert latest_status(conn, file_id) == "MISSING"


def test_restored_file_verifies_intact_again(app, client, conn):
    file_id = uploaded_id(upload(client, CONTENT))
    path = object_path(app, file_id)
    with open(path, "wb") as fh:
        fh.write(b"tampered")
    verify(client, file_id)
    with open(path, "wb") as fh:
        fh.write(CONTENT)
    verify(client, file_id)
    statuses = [v["status"] for v in db.list_verifications(conn, file_id)]
    assert statuses == ["INTACT", "MODIFIED"]  # newest first


def test_verification_history_is_shown_on_detail_page(client):
    file_id = uploaded_id(upload(client, CONTENT))
    verify(client, file_id)
    page = client.get(f"/files/{file_id}")
    assert page.status_code == 200
    assert hashlib.sha256(CONTENT).hexdigest().encode() in page.data
    assert b"INTACT" in page.data


def test_verify_all_summarises_each_outcome(app, client, conn):
    intact = uploaded_id(upload(client, b"one", filename="one.txt"))
    modified = uploaded_id(upload(client, b"two", filename="two.txt"))
    missing = uploaded_id(upload(client, b"three", filename="three.txt"))
    with open(object_path(app, modified), "ab") as fh:
        fh.write(b"!")
    os.remove(object_path(app, missing))

    resp = client.post("/verify-all", follow_redirects=True)
    assert b"3 file(s): verified 3 version(s): 1 INTACT, 1 MODIFIED, 1 MISSING." in resp.data
    assert latest_status(conn, intact) == "INTACT"
    assert latest_status(conn, modified) == "MODIFIED"
    assert latest_status(conn, missing) == "MISSING"


def test_verify_all_with_no_files(client):
    resp = client.post("/verify-all", follow_redirects=True)
    assert b"There are no files to verify." in resp.data


# --- unknown and malformed identifiers -------------------------------------

UNKNOWN_ID = "0123456789abcdef0123456789abcdef"


def test_unknown_file_id_returns_404(client):
    assert client.get(f"/files/{UNKNOWN_ID}").status_code == 404
    assert client.post(f"/files/{UNKNOWN_ID}/verify").status_code == 404


def test_malformed_file_id_returns_404(client):
    for bad in ("not-an-id", "ABCDEF0123456789ABCDEF0123456789", "..%2F..%2Fsecret"):
        assert client.get(f"/files/{bad}").status_code == 404
        assert client.post(f"/files/{bad}/verify").status_code == 404


def test_verify_rejects_get(client):
    file_id = uploaded_id(upload(client, CONTENT))
    assert client.get(f"/files/{file_id}/verify").status_code == 405


def test_error_page_is_rendered(client):
    resp = client.get(f"/files/{UNKNOWN_ID}")
    assert b"does not exist" in resp.data
