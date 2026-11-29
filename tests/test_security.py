"""CSRF protection and secret-key handling."""
import io

import pytest

from app import create_app
from conftest import test_config


@pytest.fixture
def csrf_client(app):
    app.config["CSRF_ENABLED"] = True
    return app.test_client()


def get_token(client):
    client.get("/")  # rendering a form creates the session token
    with client.session_transaction() as sess:
        return sess["_csrf_token"]


def test_post_without_csrf_token_is_rejected(csrf_client):
    resp = csrf_client.post("/verify-all")
    assert resp.status_code == 400
    assert b"CSRF" in resp.data


def test_post_with_wrong_csrf_token_is_rejected(csrf_client):
    get_token(csrf_client)
    resp = csrf_client.post("/verify-all", data={"csrf_token": "forged"})
    assert resp.status_code == 400


def test_post_with_valid_csrf_token_is_accepted(csrf_client):
    token = get_token(csrf_client)
    resp = csrf_client.post("/verify-all", data={"csrf_token": token})
    assert resp.status_code == 302


def test_upload_requires_csrf_token(csrf_client):
    data = {"file": (io.BytesIO(b"data"), "a.txt")}
    resp = csrf_client.post("/upload", data=data, content_type="multipart/form-data")
    assert resp.status_code == 400


def test_secret_key_comes_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "from-env")
    config = test_config(tmp_path)
    del config["SECRET_KEY"]
    app = create_app(config)
    assert app.config["SECRET_KEY"] == "from-env"
