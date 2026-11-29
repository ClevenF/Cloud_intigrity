"""Phase 2: version creation, modification, deletion, restoration and comparison."""
import io
import os

from app import db
from conftest import upload, uploaded_id
from test_routes import object_path

V1 = b"line one\nthe quick brown fox\nline three\n"
V2 = b"line one\nthe quick red fox\nline three\nline four\n"


def upload_version(client, file_id, content, filename="report.txt"):
    data = {"file": (io.BytesIO(content), filename)}
    return client.post(f"/files/{file_id}/versions", data=data,
                       content_type="multipart/form-data", follow_redirects=True)


def make_file(client, *contents):
    """Upload ``contents[0]`` as a new file and the rest as further versions."""
    file_id = uploaded_id(upload(client, contents[0]))
    for content in contents[1:]:
        assert upload_version(client, file_id, content).status_code == 200
    return file_id


def post(client, file_id, version_no, action):
    return client.post(f"/files/{file_id}/versions/{version_no}/{action}", follow_redirects=True)


def read(app, file_id, version_no):
    with open(object_path(app, file_id, version_no), "rb") as fh:
        return fh.read()


def statuses_by_version(conn, file_id):
    return {v["version_no"]: v["last_status"] for v in db.list_versions(conn, file_id)}


# --- creating versions -----------------------------------------------------

def test_new_version_preserves_previous_version(app, client, conn):
    file_id = make_file(client, V1, V2)
    versions = db.list_versions(conn, file_id)
    assert [v["version_no"] for v in versions] == [2, 1]
    assert read(app, file_id, 1) == V1
    assert read(app, file_id, 2) == V2
    assert versions[0]["object_id"] != versions[1]["object_id"]
    assert db.current_version(conn, file_id)["version_no"] == 2


def test_each_version_has_its_own_digest_and_timestamp(conn, client):
    file_id = make_file(client, V1, V2)
    v2, v1 = db.list_versions(conn, file_id)
    assert v1["sha256"] != v2["sha256"]
    assert v1["created_at"] < v2["created_at"]


def test_identical_upload_creates_no_version(app, client, conn):
    file_id = make_file(client, V1)
    resp = upload_version(client, file_id, V1)
    assert b"identical to version 1" in resp.data
    assert len(db.list_versions(conn, file_id)) == 1
    assert len(os.listdir(app.config["STORAGE_DIR"])) == 1  # duplicate object removed


def test_invalid_version_upload_is_rejected(client, conn):
    file_id = make_file(client, V1)
    resp = client.post(f"/files/{file_id}/versions", data={}, content_type="multipart/form-data")
    assert resp.status_code == 400
    assert b"no file field" in resp.data
    resp = upload_version(client, file_id, b"", filename="empty.txt")
    assert b"Empty files cannot be stored" in resp.data
    assert len(db.list_versions(conn, file_id)) == 1


def test_version_upload_to_unknown_file_is_404(client):
    resp = upload_version(client, "0123456789abcdef0123456789abcdef", V1)
    assert resp.status_code == 404


def test_listing_shows_current_version(client):
    make_file(client, V1, V2)
    page = client.get("/")
    assert b"v2" in page.data and b"(2 stored)" in page.data


# --- verifying versions ----------------------------------------------------

def test_verify_checks_every_live_version(client, conn):
    file_id = make_file(client, V1, V2)
    resp = client.post(f"/files/{file_id}/verify", follow_redirects=True)
    assert b"verified 2 version(s): 2 INTACT" in resp.data
    assert statuses_by_version(conn, file_id) == {1: "INTACT", 2: "INTACT"}


def test_tampering_with_an_old_version_is_detected(app, client, conn):
    file_id = make_file(client, V1, V2)
    with open(object_path(app, file_id, 1), "ab") as fh:
        fh.write(b"injected\n")
    resp = client.post(f"/files/{file_id}/verify", follow_redirects=True)
    assert b"File integrity: version 1: MODIFIED" in resp.data
    assert statuses_by_version(conn, file_id) == {1: "MODIFIED", 2: "INTACT"}
    assert b"MODIFIED" in client.get("/").data  # file-level status shows the worst version


def test_unverified_new_version_resets_file_status(client):
    file_id = make_file(client, V1)
    client.post(f"/files/{file_id}/verify")
    upload_version(client, file_id, V2)
    assert b"NOT VERIFIED" in client.get("/").data


# --- deleting versions -----------------------------------------------------

def test_authorised_deletion_keeps_metadata_and_is_not_missing(app, client, conn):
    file_id = make_file(client, V1, V2)
    path = object_path(app, file_id, 1)
    resp = post(client, file_id, 1, "delete")
    assert b"Deleted the stored content of version 1" in resp.data
    assert not os.path.exists(path)
    v1 = db.get_version(conn, file_id, 1)
    assert v1["deleted_at"] is not None and v1["sha256"]  # record kept
    resp = client.post(f"/files/{file_id}/verify", follow_redirects=True)
    assert b"verified 1 version(s): 1 INTACT" in resp.data  # deleted version not checked
    assert b"DELETED" in resp.data


def test_unauthorised_deletion_is_reported_missing(app, client, conn):
    file_id = make_file(client, V1, V2)
    os.remove(object_path(app, file_id, 1))  # deleted outside the application
    client.post(f"/files/{file_id}/verify")
    assert statuses_by_version(conn, file_id)[1] == "MISSING"


def test_current_version_cannot_be_deleted(app, client, conn):
    file_id = make_file(client, V1, V2)
    resp = post(client, file_id, 2, "delete")
    assert b"current version cannot be deleted" in resp.data
    assert db.get_version(conn, file_id, 2)["deleted_at"] is None
    assert read(app, file_id, 2) == V2


def test_deleted_version_cannot_be_deleted_again(client):
    file_id = make_file(client, V1, V2)
    post(client, file_id, 1, "delete")
    assert b"was deleted and cannot be deleted" in post(client, file_id, 1, "delete").data


def test_unknown_version_is_404(client):
    file_id = make_file(client, V1)
    assert client.post(f"/files/{file_id}/versions/9/delete").status_code == 404
    assert client.post(f"/files/{file_id}/versions/9/restore").status_code == 404
    assert client.post(f"/files/{file_id}/versions/abc/restore").status_code == 404


# --- restoring versions ----------------------------------------------------

def test_restore_creates_new_version_with_old_content(app, client, conn):
    file_id = make_file(client, V1, V2)
    resp = post(client, file_id, 1, "restore")
    assert b"Restored version 1 as new version 3" in resp.data
    v3 = db.current_version(conn, file_id)
    assert v3["version_no"] == 3 and v3["restored_from"] == 1
    assert v3["sha256"] == db.get_version(conn, file_id, 1)["sha256"]
    assert read(app, file_id, 3) == V1
    assert read(app, file_id, 1) == V1 and read(app, file_id, 2) == V2  # history intact


def test_restoring_a_tampered_version_is_refused(app, client, conn):
    file_id = make_file(client, V1, V2)
    with open(object_path(app, file_id, 1), "r+b") as fh:
        fh.write(b"LINE")
    resp = post(client, file_id, 1, "restore")
    assert b"Cannot restore version 1: its stored object is MODIFIED" in resp.data
    assert len(db.list_versions(conn, file_id)) == 2
    assert len(os.listdir(app.config["STORAGE_DIR"])) == 2  # partial copy removed


def test_restoring_a_missing_version_is_refused(app, client, conn):
    file_id = make_file(client, V1, V2)
    os.remove(object_path(app, file_id, 1))
    resp = post(client, file_id, 1, "restore")
    assert b"its stored object is MISSING" in resp.data
    assert len(db.list_versions(conn, file_id)) == 2


def test_restoring_a_deleted_version_is_refused(client, conn):
    file_id = make_file(client, V1, V2)
    post(client, file_id, 1, "delete")
    assert b"was deleted and cannot be restored" in post(client, file_id, 1, "restore").data
    assert len(db.list_versions(conn, file_id)) == 2


def test_restoring_the_current_version_is_refused(client):
    file_id = make_file(client, V1, V2)
    assert b"already the current version" in post(client, file_id, 2, "restore").data


def test_restoring_content_equal_to_current_is_refused(client, conn):
    file_id = make_file(client, V1, V2)
    post(client, file_id, 1, "restore")  # v3 == v1
    assert b"same content as the current version 3" in post(client, file_id, 1, "restore").data
    assert len(db.list_versions(conn, file_id)) == 3


# --- comparing versions ----------------------------------------------------

def compare(client, file_id, old, new):
    return client.get(f"/files/{file_id}/compare?old={old}&new={new}", follow_redirects=True)


def test_compare_text_versions(client):
    file_id = make_file(client, V1, V2)
    resp = compare(client, file_id, 1, 2)
    assert resp.status_code == 200
    assert b"1 changed" in resp.data and b"1 inserted" in resp.data and b"0 deleted" in resp.data
    assert b'<span class="hl">brown</span>' in resp.data
    assert b'<span class="hl">red</span>' in resp.data


def test_compare_escapes_file_content(client):
    file_id = make_file(client, b"safe\n", b"<script>alert(1)</script>\n")
    resp = compare(client, file_id, 1, 2)
    assert b"<script>alert(1)</script>" not in resp.data
    assert b"&lt;script&gt;" in resp.data


def test_compare_binary_versions(client):
    file_id = make_file(client, b"\x89PNG\x00\x01", b"\x89PNG\x00\x02")
    resp = compare(client, file_id, 1, 2)
    assert b"Not UTF-8 text: compared as whole files. Contents differ." in resp.data


def test_compare_refuses_tampered_version(app, client):
    file_id = make_file(client, V1, V2)
    with open(object_path(app, file_id, 2), "ab") as fh:
        fh.write(b"x")
    resp = compare(client, file_id, 1, 2)
    assert b"Version 2 is MODIFIED" in resp.data
    assert b"changed</span>" not in resp.data  # no diff shown


def test_compare_refuses_deleted_version(client):
    file_id = make_file(client, V1, V2, V1 + b"more\n")
    post(client, file_id, 1, "delete")
    assert b"was deleted and cannot be compared" in compare(client, file_id, 1, 3).data


def test_compare_parameter_validation(client):
    file_id = make_file(client, V1, V2)
    assert client.get(f"/files/{file_id}/compare").status_code == 400
    assert client.get(f"/files/{file_id}/compare?old=1&new=1").status_code == 400
    assert client.get(f"/files/{file_id}/compare?old=x&new=2").status_code == 400
    assert client.get(f"/files/{file_id}/compare?old=1&new=7").status_code == 404
