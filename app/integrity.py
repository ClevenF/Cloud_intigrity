"""SHA-256 integrity verification.

This module has no Flask dependency so that the experiment scripts in later
phases can call it directly when measuring the baseline.
"""
import hashlib
import os
import time
from dataclasses import dataclass
from typing import Optional

HASH_ALGORITHM = "sha256"

INTACT = "INTACT"      # digest matches the reference
MODIFIED = "MODIFIED"  # object exists but its digest differs
MISSING = "MISSING"    # object is absent (deleted, moved, or replaced by a directory)
ERROR = "ERROR"        # object exists but could not be read (e.g. permission denied)


@dataclass(frozen=True)
class VerificationResult:
    status: str
    expected_sha256: str
    observed_sha256: Optional[str]
    observed_size: Optional[int]
    duration_ms: float
    detail: str


def sha256_file(path):
    """Return the lowercase hex SHA-256 digest of the file at ``path``."""
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, HASH_ALGORITHM).hexdigest()


def verify_object(path, expected_sha256):
    """Recompute the digest of ``path`` and compare it with ``expected_sha256``.

    The comparison relies only on the digest. Size is reported for
    information; a same-size modification is still detected by the digest.
    """
    start = time.perf_counter()
    expected = expected_sha256.lower()
    observed_hash = None
    observed_size = None

    if not os.path.isfile(path):
        status, detail = MISSING, "Stored object not found."
    else:
        try:
            with open(path, "rb") as fh:
                observed_size = os.fstat(fh.fileno()).st_size
                observed_hash = hashlib.file_digest(fh, HASH_ALGORITHM).hexdigest()
        except FileNotFoundError:
            status, detail = MISSING, "Stored object disappeared during verification."
        except OSError as exc:
            status, detail = ERROR, f"Could not read stored object: {exc.strerror or exc}"
        else:
            if observed_hash == expected:
                status, detail = INTACT, "SHA-256 digest matches the reference digest."
            else:
                status, detail = MODIFIED, "SHA-256 digest differs from the reference digest."

    duration_ms = (time.perf_counter() - start) * 1000
    return VerificationResult(status, expected, observed_hash, observed_size, duration_ms, detail)
