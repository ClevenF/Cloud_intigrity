"""Shared fixtures: every test gets its own temporary database and object store."""
import io
import re

import pytest

from app import create_app, db, services


def test_config(tmp_path, **overrides):
    """Configuration that keeps every file of one test inside ``tmp_path``."""
    return {
        "TESTING": True,
        "SECRET_KEY": "test-only-secret",
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "STORAGE_DIR": str(tmp_path / "storage"),
        "AUDIT_KEY_PATH": str(tmp_path / "keys" / "audit.key"),
        "CHECKPOINT_KEY_PATH": str(tmp_path / "keys" / "checkpoint.key"),
        "CHECKPOINT_PATH": str(tmp_path / "checkpoints" / "checkpoints.jsonl"),
        "RESULTS_DIR": str(tmp_path / "results"),
        "CSRF_ENABLED": False,  # tests in test_security.py turn it back on
        **overrides,
    }


test_config.__test__ = False  # not a test, despite the name


@pytest.fixture
def app(tmp_path):
    yield create_app(test_config(tmp_path))


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def conn(app):
    c = db.connect(app.config["DATABASE"])
    yield c
    c.close()


@pytest.fixture
def svc(app, conn):
    """The framework's services on their own connection (as an experiment script would use)."""
    return services.from_config(app.config, conn)


def upload(client, content=b"hello integrity\n", filename="report.txt", **extra):
    """POST a file to /upload and return the response (redirects not followed)."""
    data = {"file": (io.BytesIO(content), filename), **extra}
    return client.post("/upload", data=data, content_type="multipart/form-data")


def uploaded_id(response):
    """Extract the generated file ID from the redirect after a successful upload."""
    assert response.status_code == 302, response.status_code
    match = re.search(r"/files/([0-9a-f]{32})$", response.headers["Location"])
    assert match, response.headers["Location"]
    return match.group(1)
