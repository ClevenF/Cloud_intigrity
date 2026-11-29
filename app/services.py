"""Wiring of the framework's components for one database connection.

``Services`` bundles the object store, the audit log and the checkpoint store
so that versioning and integrity checks can be called the same way from the
web routes, the CLI commands, the tests and the experiment scripts.
"""
import os
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Optional

from . import db
from .audit import AuditLog
from .checkpoints import CheckpointStore
from .keys import load_key
from .storage import LocalObjectStore


@dataclass
class Services:
    conn: object
    store: LocalObjectStore
    audit: AuditLog
    checkpoints: Optional[CheckpointStore] = None
    checkpoint_interval: int = 1

    @contextmanager
    def write(self):
        """One atomic unit of work: database rows plus their audit records.

        After the transaction commits, a checkpoint of the new log head is
        written if enough records have accumulated since the last one. The
        checkpoint is written after the commit, so a failure there never loses
        an operation; it only widens the window of unanchored records.
        """
        with db.transaction(self.conn):
            yield self
        self.checkpoint_if_due()

    def checkpoint_if_due(self, force=False):
        if self.checkpoints is None:
            return None
        interval = 1 if force else self.checkpoint_interval
        return self.checkpoints.checkpoint_if_due(self.conn, interval)


def load_keys(config, conn):
    """Load (or, on first use only, create) the audit and checkpoint keys into ``config``."""
    if not config.get("AUDIT_KEY"):
        config["AUDIT_KEY"] = load_key(
            config["AUDIT_KEY_PATH"], env_var="AUDIT_HMAC_KEY",
            create=db.count_audit_records(conn) == 0)
    if config.get("CHECKPOINTS_ENABLED") and not config.get("CHECKPOINT_KEY"):
        path = config["CHECKPOINT_PATH"]
        no_checkpoints = not os.path.exists(path) or os.path.getsize(path) == 0
        config["CHECKPOINT_KEY"] = load_key(
            config["CHECKPOINT_KEY_PATH"], env_var="CHECKPOINT_HMAC_KEY",
            create=no_checkpoints)


def from_config(config, conn):
    checkpoints = None
    if config.get("CHECKPOINTS_ENABLED"):
        checkpoints = CheckpointStore(config["CHECKPOINT_PATH"], config["CHECKPOINT_KEY"])
    return Services(
        conn=conn,
        store=LocalObjectStore(config["STORAGE_DIR"]),
        audit=AuditLog(config["AUDIT_KEY"]),
        checkpoints=checkpoints,
        checkpoint_interval=int(config.get("CHECKPOINT_INTERVAL", 1)),
    )
