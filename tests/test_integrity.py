"""Unit tests for the SHA-256 verification module (no Flask involved)."""
import hashlib
import os

from app import integrity
from app.integrity import ERROR, INTACT, MISSING, MODIFIED, sha256_file, verify_object

# FIPS 180-2 test vector: SHA-256("abc")
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def write(path, data):
    path.write_bytes(data)
    return str(path)


def test_sha256_matches_known_test_vector(tmp_path):
    assert sha256_file(write(tmp_path / "abc", b"abc")) == ABC_SHA256


def test_unchanged_file_is_intact(tmp_path):
    path = write(tmp_path / "f", b"original content")
    result = verify_object(path, hashlib.sha256(b"original content").hexdigest())
    assert result.status == INTACT
    assert result.observed_size == len(b"original content")
    assert result.duration_ms >= 0


def test_reference_digest_comparison_is_case_insensitive(tmp_path):
    path = write(tmp_path / "f", b"abc")
    assert verify_object(path, ABC_SHA256.upper()).status == INTACT


def test_modified_file_is_detected(tmp_path):
    path = write(tmp_path / "f", b"abc")
    with open(path, "ab") as fh:
        fh.write(b"d")
    result = verify_object(path, ABC_SHA256)
    assert result.status == MODIFIED
    assert result.observed_sha256 == hashlib.sha256(b"abcd").hexdigest()


def test_same_size_modification_is_detected(tmp_path):
    # A single flipped byte keeps the size identical; only the digest reveals it.
    path = write(tmp_path / "f", b"abc")
    write(tmp_path / "f", b"abd")
    result = verify_object(path, ABC_SHA256)
    assert result.status == MODIFIED
    assert result.observed_size == 3


def test_deleted_file_is_missing(tmp_path):
    path = write(tmp_path / "f", b"abc")
    os.remove(path)
    result = verify_object(path, ABC_SHA256)
    assert result.status == MISSING
    assert result.observed_sha256 is None


def test_file_replaced_by_directory_is_missing(tmp_path):
    path = tmp_path / "f"
    path.mkdir()
    assert verify_object(str(path), ABC_SHA256).status == MISSING


def test_unreadable_file_is_error(tmp_path, monkeypatch):
    path = write(tmp_path / "f", b"abc")

    def deny(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    # Shadow the built-in open() inside the integrity module only.
    monkeypatch.setattr(integrity, "open", deny, raising=False)
    result = verify_object(path, ABC_SHA256)
    assert result.status == ERROR
    assert "Permission denied" in result.detail
