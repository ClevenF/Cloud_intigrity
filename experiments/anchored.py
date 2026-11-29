"""Emulations of externally anchored integrity, for the comparison with the base paper.

BA: the base paper's scheme (Ahmed, Zubair & Tawfik, Sci. Rep. 16:16697, 2026)
    Their FileRegistry smart contract stores, per file, the SHA-256 digest of
    the stored ciphertext and a status flag, and verification recomputes the
    digest and compares it with the on-chain value (VERIFIED / TAMPERED /
    NOT_FOUND). We emulate the integrity part only, and generously:

    * every version (not just the first upload) is registered when it is
      created, and an authorised deletion is registered as a status change.
      The paper describes registration once per file and no update function;
    * the registry is immutable to every attacker, including A5, as the
      paper assumes for the blockchain (honest-majority consensus);
    * the verifier enumerates every registered version (as an owner could from
      the contract's FileRegistered events) and also reports live database
      versions that were never registered (NOT_FOUND).

    The scheme keeps no operation history, so it has nothing to check when only
    the history is attacked.

V3A: the full framework (V3) with an immutable checkpoint store
    The checkpoints are read from a copy taken before the attack, which no
    attacker can modify or truncate: what a blockchain, a transparency log or
    WORM object storage would provide. Attacks that only modify the checkpoint
    store are impossible against such a store; they are reported as prevented
    (not applicable), not as detected or missed.

Neither emulation measures the cost of the external store; see the paper for
the base paper's reported costs.
"""
import os
import shutil

from app import db
from app.checkpoints import CheckpointStore
from app.checks import FILE, Finding
from app.integrity import INTACT, verify_object

NOT_FOUND = "NOT_FOUND"

# Attacks whose only effect is on the checkpoint store: impossible if it is immutable.
PREVENTED_BY_IMMUTABLE_STORE = {"tamper_checkpoint"}


def capture_registry(conn):
    """What the emulated registry holds after the authorised workload.

    Called before the attack, when the database still reflects only authorised
    operations, so it equals what each registration transaction would have
    written: one entry per version with its object, digest and status.
    """
    return {(row["file_id"], row["version_no"]): {"object_id": row["object_id"],
                                                    "sha256": row["sha256"],
                                                    "deleted": row["deleted_at"] is not None}
            for row in db.all_versions(conn)}


def check_registry(svc, registry):
    """BA verification: recompute each registered, live version's digest."""
    findings = []
    for (file_id, version_no), entry in sorted(registry.items()):
        if entry["deleted"]:
            continue
        result = verify_object(svc.store.path_for(entry["object_id"]), entry["sha256"])
        if result.status != INTACT:
            findings.append(Finding(FILE, result.status, result.detail, file_id, version_no))
    for row in db.live_versions(svc.conn):
        if (row["file_id"], row["version_no"]) not in registry:
            findings.append(Finding(FILE, NOT_FOUND, "Live version was never registered.",
                                    row["file_id"], row["version_no"]))
    return findings


def preserve_checkpoints(checkpoint_path, anchor_dir):
    """Copy the checkpoint store to where no attack can reach it; return the copy's path."""
    os.makedirs(anchor_dir, exist_ok=True)
    copy = os.path.join(anchor_dir, "checkpoints.jsonl")
    if os.path.exists(checkpoint_path):
        shutil.copy2(checkpoint_path, copy)
    else:
        open(copy, "wb").close()
    return copy


def immutable_store(anchor_path, key):
    return CheckpointStore(anchor_path, key)
