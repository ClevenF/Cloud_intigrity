"""Local filesystem object store that stands in for cloud object storage.

Objects are addressed only by server-generated IDs. User-supplied file names
are never used to build filesystem paths.
"""
import hashlib
import os
import re
import uuid

from .integrity import HASH_ALGORITHM

OBJECT_ID_RE = re.compile(r"[0-9a-f]{32}")
CHUNK_SIZE = 1024 * 1024


class InvalidObjectIdError(ValueError):
    pass


class EmptyObjectError(ValueError):
    pass


def new_id():
    """Return a fresh random 32-char hex identifier (used for files and objects)."""
    return uuid.uuid4().hex


def is_valid_object_id(object_id):
    return isinstance(object_id, str) and OBJECT_ID_RE.fullmatch(object_id) is not None


class LocalObjectStore:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)

    def path_for(self, object_id):
        """Map an object ID to its path. Rejects anything that is not a 32-char hex ID."""
        if not is_valid_object_id(object_id):
            raise InvalidObjectIdError(f"invalid object id: {object_id!r}")
        return os.path.join(self.root, object_id)

    def put(self, stream):
        """Copy ``stream`` into a new object, hashing it in the same pass.

        The data is written to a temporary file first and renamed into place,
        so a failed upload never leaves a partial object behind.
        Returns ``(object_id, size_bytes, sha256_hex)``.
        """
        object_id = new_id()
        final_path = self.path_for(object_id)
        tmp_path = final_path + ".part"
        digest = hashlib.new(HASH_ALGORITHM)
        size = 0
        try:
            with open(tmp_path, "xb") as out:
                while chunk := stream.read(CHUNK_SIZE):
                    digest.update(chunk)
                    out.write(chunk)
                    size += len(chunk)
            if size == 0:
                raise EmptyObjectError("refusing to store an empty object")
            os.replace(tmp_path, final_path)
        except BaseException:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise
        return object_id, size, digest.hexdigest()

    def delete(self, object_id):
        path = self.path_for(object_id)
        if os.path.exists(path):
            os.remove(path)
