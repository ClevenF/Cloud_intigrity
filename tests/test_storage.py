"""Unit tests for the local object store that simulates cloud storage."""
import hashlib
import io
import os

import pytest

from app.storage import EmptyObjectError, InvalidObjectIdError, LocalObjectStore


@pytest.fixture
def store(tmp_path):
    return LocalObjectStore(tmp_path / "objects")


def test_put_returns_id_size_and_digest(store):
    data = b"x" * (3 * 1024 * 1024 + 7)  # spans several 1 MiB chunks
    object_id, size, digest = store.put(io.BytesIO(data))
    assert size == len(data)
    assert digest == hashlib.sha256(data).hexdigest()
    with open(store.path_for(object_id), "rb") as fh:
        assert fh.read() == data


def test_identical_content_gets_distinct_ids(store):
    first, _, digest1 = store.put(io.BytesIO(b"same"))
    second, _, digest2 = store.put(io.BytesIO(b"same"))
    assert first != second
    assert digest1 == digest2


def test_empty_object_is_rejected_without_leftovers(store):
    with pytest.raises(EmptyObjectError):
        store.put(io.BytesIO(b""))
    assert os.listdir(store.root) == []


@pytest.mark.parametrize("bad_id", [
    "../secret",
    "..\\secret",
    "A" * 32,                 # uppercase hex is not a generated ID
    "0" * 31,                 # too short
    "0" * 33,                 # too long
    "0" * 31 + "g",           # non-hex character
    "",
    None,
])
def test_path_for_rejects_invalid_ids(store, bad_id):
    with pytest.raises(InvalidObjectIdError):
        store.path_for(bad_id)


def test_path_for_stays_inside_root(store):
    path = store.path_for("0123456789abcdef0123456789abcdef")
    assert os.path.dirname(path) == store.root


def test_delete_removes_object_and_ignores_absent_ones(store):
    object_id, _, _ = store.put(io.BytesIO(b"data"))
    store.delete(object_id)
    assert not os.path.exists(store.path_for(object_id))
    store.delete(object_id)  # second delete is a no-op
