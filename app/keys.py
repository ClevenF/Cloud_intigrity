"""Loading and creating the HMAC keys.

There are two independent 256-bit keys:

* the audit key authenticates audit-log records (app/audit.py);
* the checkpoint key authenticates checkpoints (app/checkpoints.py).

Keeping them separate means an attacker who steals the audit key still cannot
forge checkpoints. Each key is read from an environment variable (hex) if set,
otherwise from a file outside the database. A key is generated only when
nothing protected by it exists yet; a missing key for existing records is an
error rather than a silent replacement, because a new key would make every
existing record unverifiable.
"""
import os
import secrets

KEY_BYTES = 32


class KeyFileError(RuntimeError):
    """A required key is missing or malformed."""


def load_key(path, env_var=None, create=False):
    """Return the key as bytes.

    ``create`` allows generating a new key file when none exists; callers pass
    True only when no records protected by this key exist yet.
    """
    if env_var and os.environ.get(env_var):
        return _parse(os.environ[env_var], env_var)
    if os.path.exists(path):
        with open(path, encoding="ascii") as fh:
            return _parse(fh.read().strip(), path)
    if not create:
        raise KeyFileError(
            f"Key file {path} is missing but records protected by it already exist. "
            "Restore the key from your backup; generating a new key would make the "
            "existing records unverifiable.")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key_hex = secrets.token_hex(KEY_BYTES)
    # "x" mode fails instead of overwriting if another process created it first.
    with open(path, "x", encoding="ascii") as fh:
        fh.write(key_hex)
    return bytes.fromhex(key_hex)


def _parse(text, source):
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise KeyFileError(f"Key from {source} is not valid hexadecimal.") from None
    if len(key) < KEY_BYTES:
        raise KeyFileError(f"Key from {source} must be at least {KEY_BYTES} bytes.")
    return key
