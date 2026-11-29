"""Self-contained test systems for experiments, built without Flask.

An ``Env`` is one complete installation in its own directory: database, object
store, checkpoint file and (in-memory) keys. ``build_env`` fills it with a
deterministic workload of files, versions, restores, deletions and
verifications, so that every experiment trial starts from a realistic and
reproducible state.
"""
import io
import os
import random
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from app import db, versioning
from app.audit import AuditLog
from app.checkpoints import CheckpointStore
from app.services import Services
from app.storage import LocalObjectStore

WORDS = ("integrity cloud storage audit record version digest object checkpoint chain "
         "provenance verify tamper evidence hash key policy retention backup replica "
         "contract invoice report budget schedule review approval").split()


def random_text(rng, lines):
    return "".join(" ".join(rng.choice(WORDS) for _ in range(rng.randint(4, 12))) + "\n"
                   for _ in range(lines)).encode("ascii")


def edit_text(rng, data):
    """Return a copy of ``data`` with a few lines changed, inserted or deleted."""
    lines = data.decode("ascii").splitlines(keepends=True)
    for _ in range(rng.randint(1, 3)):
        op = rng.choice(("change", "insert", "delete")) if len(lines) > 2 else "insert"
        i = rng.randrange(len(lines))
        if op == "change":
            lines[i] = " ".join(rng.choice(WORDS) for _ in range(rng.randint(4, 12))) + "\n"
        elif op == "insert":
            lines.insert(i, " ".join(rng.choice(WORDS) for _ in range(6)) + "\n")
        else:
            del lines[i]
    return "".join(lines).encode("ascii")


def edit_bytes(rng, data):
    """Return a copy of binary ``data`` with a few bytes changed and some appended."""
    data = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        data[rng.randrange(len(data))] = rng.randrange(256)
    return bytes(data) + rng.randbytes(rng.randint(0, 64))


@dataclass
class Env:
    root: Path
    interval: int = 1
    checkpoints_enabled: bool = True
    audit_key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    checkpoint_key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    svc: Services = None

    @property
    def db_path(self):
        return str(self.root / "db.sqlite3")

    @property
    def storage_dir(self):
        return str(self.root / "storage")

    @property
    def checkpoint_path(self):
        return str(self.root / "checkpoints" / "checkpoints.jsonl")

    def open(self):
        os.makedirs(self.root, exist_ok=True)
        conn = db.connect(self.db_path)
        db.init_db(conn)
        checkpoints = (CheckpointStore(self.checkpoint_path, self.checkpoint_key)
                       if self.checkpoints_enabled else None)
        self.svc = Services(conn=conn, store=LocalObjectStore(self.storage_dir),
                            audit=AuditLog(self.audit_key), checkpoints=checkpoints,
                            checkpoint_interval=self.interval)
        return self.svc

    def close(self):
        if self.svc is not None:
            self.svc.conn.close()
            self.svc = None

    def snapshot(self, name="snapshot"):
        """Copy the database and object store (what a backup would contain)."""
        dest = self.root / name
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir()
        self.svc.conn.execute("PRAGMA wal_checkpoint")  # no-op in rollback-journal mode
        shutil.copy2(self.db_path, dest / "db.sqlite3")
        shutil.copytree(self.storage_dir, dest / "storage")
        return dest

    def destroy(self):
        self.close()
        remove_tree(self.root)


def remove_tree(path):
    """Delete a directory tree, failing loudly: leftovers would contaminate later trials."""
    if not os.path.exists(path):
        return
    errors = []
    shutil.rmtree(path, onexc=lambda func, p, exc: errors.append(f"{p}: {exc}"))
    if errors:
        raise RuntimeError("could not remove trial directory: " + "; ".join(errors[:3]))


def build_env(root, seed, files=4, versions=3, lines=40, interval=1, checkpoints=True,
              snapshot_at=None, binary=False):
    """Create an Env with a deterministic workload.

    ``binary`` uses random binary content (about 50 bytes per "line") instead
    of text. ``snapshot_at`` (0..1) takes a snapshot after that fraction of
    the files has been created, for rollback attacks. Returns ``(env, snapshot_dir)``.
    """
    rng = random.Random(seed)
    remove_tree(root)  # every trial starts from an empty directory
    env = Env(Path(root), interval=interval, checkpoints_enabled=checkpoints)
    svc = env.open()
    snapshot_dir = None
    for index in range(files):
        if snapshot_at is not None and snapshot_dir is None and index >= files * snapshot_at:
            snapshot_dir = env.snapshot()
        name = f"doc{index}.bin" if binary else f"doc{index}.txt"
        content = rng.randbytes(lines * 50) if binary else random_text(rng, lines)
        file_id, _ = versioning.create_file(svc, io.BytesIO(content), name)
        for _ in range(versions - 1):
            content = edit_bytes(rng, content) if binary else edit_text(rng, content)
            versioning.add_version(svc, file_id, io.BytesIO(content), name)
        if versions >= 3 and rng.random() < 0.5:
            versioning.restore_version(svc, db.get_version(svc.conn, file_id, 1))
        if versions >= 2 and rng.random() < 0.5:
            versioning.delete_version(svc, db.get_version(svc.conn, file_id, 1))
        versioning.verify_versions(svc, db.live_versions(svc.conn, file_id))
    if snapshot_at is not None and snapshot_dir is None:
        snapshot_dir = env.snapshot()
    versioning.verify_versions(svc, db.live_versions(svc.conn))
    return env, snapshot_dir
