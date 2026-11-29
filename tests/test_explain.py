"""Plain-language explanations of statuses and findings in the web interface."""
import os
import sqlite3

from app import audit, checkpoints, checks, explain
from app.integrity import ERROR, INTACT, MISSING, MODIFIED
from conftest import upload, uploaded_id


def _codes(module, names):
    return {getattr(module, name) for name in names}


def test_every_finding_code_has_an_explanation():
    codes = {MODIFIED, MISSING, ERROR}
    codes |= _codes(checks, ("UNAUDITED_FILE", "UNAUDITED_VERSION", "FILE_ROW_REMOVED",
                             "VERSION_ROW_REMOVED", "FILE_NAME_MISMATCH", "REFERENCE_MISMATCH",
                             "UNAUDITED_DELETION", "DELETION_REVERSED", "UNKNOWN_VERSION_EVENT"))
    codes |= _codes(audit, ("SEQ_GAP", "BAD_PREV_HASH", "BAD_RECORD_HASH", "BAD_HMAC", "MALFORMED"))
    codes |= _codes(checkpoints, ("CP_MALFORMED", "CP_BAD_HASH", "CP_BAD_MAC", "CP_GAP",
                                  "CP_BAD_LINK", "CP_SEQ_ORDER", "LOG_TRUNCATED",
                                  "CP_RECORD_MISMATCH", "NO_CHECKPOINT"))
    assert codes <= set(explain.FINDINGS)
    for code in codes:
        e = explain.FINDINGS[code]
        assert e.headline and e.meaning and code not in e.headline


def test_every_status_has_an_explanation():
    for status in (INTACT, MODIFIED, MISSING, ERROR, None):
        assert explain.status(status)


def test_unknown_code_falls_back_to_the_technical_message():
    e = explain.finding("SOMETHING_NEW", "raw message")
    assert (e.headline, e.meaning) == ("SOMETHING_NEW", "raw message")


def test_pages_show_plain_explanations_beside_codes(app, client):
    file_id = uploaded_id(upload(client))
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("UPDATE versions SET sha256 = ?", ("0" * 64,))
    conn.commit()
    conn.close()
    page = client.get(f"/files/{file_id}").data
    assert b"Saved fingerprint was replaced" in page and b"REFERENCE_MISMATCH" in page
    page = client.post("/integrity").data
    assert b"Saved fingerprint was replaced" in page and b"Database records</strong>: 1" in page


def test_verify_flash_and_index_legend_explain_a_modified_file(app, client):
    file_id = uploaded_id(upload(client))
    path = os.path.join(app.config["STORAGE_DIR"], os.listdir(app.config["STORAGE_DIR"])[0])
    with open(path, "ab") as fh:
        fh.write(b"x")
    page = client.post(f"/files/{file_id}/verify", follow_redirects=True).data
    assert b"File content was changed" in page
    assert b"Warning: a stored version of this file is MODIFIED" in page
    index = client.get("/").data
    assert explain.status(MODIFIED).encode() in index
    assert explain.status(INTACT).encode() not in index  # the legend lists only statuses shown
