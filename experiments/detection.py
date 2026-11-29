"""Detection trials: build a system, attack it, check it with every variant.

Variants (all share the same stored data; they differ only in which
verification layers run):

    B0  baseline     file integrity only: objects vs. reference digests in the DB
                     (the Phase 1 mechanism; the conventional approach)
    V1  + chain      B0 + audit hash chain + metadata cross-check, without HMAC
    V2  + HMAC       V1 with HMAC-SHA-256 authentication of every record
    V3  + checkpoint V2 + independent authenticated checkpoints (full framework)

Two further variants compare against externally anchored integrity (see
experiments/anchored.py for exactly what they emulate and assume):

    BA  base paper   per-version SHA-256 digests in an immutable registry
                     (the integrity mechanism of Ahmed et al., 2026); no history
    V3A V3 + anchor  V3 with an immutable checkpoint store (blockchain / WORM)

The scale experiment (experiments/scale.py) adds incremental checking:

    V3I        V3 history layers checked incrementally (app/incremental.py) from
               the verifier state of a clean check just before the attack
    V3I-s      V3I that also re-verifies s random records of verified history

An attack counts as detected by a variant if that variant reports at least one
finding. A clean (unattacked) system must produce no finding in any variant;
any finding there is a false positive. ``detected`` is None when the attack
cannot be carried out against that variant's deployment (V3A: attacks that only
modify the checkpoint store); such trials are excluded from its rates.
"""
import random
from dataclasses import dataclass, field

from app import incremental
from app.checks import run_system_check

from . import anchored
from .attacks import AttackNotApplicable, Target, close_connections
from .env import build_env

VARIANTS = {
    "B0": {"use_audit": False},
    "V1": {"use_hmac": False, "use_checkpoints": False},
    "V2": {"use_checkpoints": False},
    "V3": {},
    "BA": {"anchored_digests": True},
    "V3A": {"immutable_checkpoints": True},
}
FRAMEWORK_VARIANTS = ("B0", "V1", "V2", "V3")  # the ablation proper
VARIANT_TITLES = {
    "B0": "Baseline (SHA-256 reference digests)",
    "V1": "+ hash chain and metadata cross-check",
    "V2": "+ HMAC authentication",
    "V3": "+ independent checkpoints (full)",
    "BA": "Base paper: per-version digests in an immutable registry",
    "V3A": "V3 with an immutable checkpoint store",
}


@dataclass
class TrialResult:
    attack_id: str
    seed: int
    description: str
    detected: dict = field(default_factory=dict)       # variant -> bool
    layers: dict = field(default_factory=dict)         # variant -> sorted layer names
    codes: dict = field(default_factory=dict)          # variant -> sorted finding codes
    applicable: bool = True


def run_trial(attack, root, seed, interval=1, workload=None, variants=VARIANTS):
    """Run one trial. ``attack=None`` runs a clean system (false-positive check)."""
    workload = dict(workload or {})
    needs_snapshot = bool(attack and attack.needs_snapshot)
    env, snapshot = build_env(root, seed, interval=interval,
                              snapshot_at=workload.pop("snapshot_at", 0.5) if needs_snapshot else None,
                              **workload)
    attack_id = attack.id if attack else "none"
    try:
        # Taken before the attack: what an external, immutable anchor holds.
        registry = anchored.capture_registry(env.svc.conn)
        anchor_path = anchored.preserve_checkpoints(env.checkpoint_path, env.root / "anchor")
        verifier_state = None
        if any(o.get("incremental") for o in variants.values()):
            # The verifier's state after a clean check just before the attack: the
            # worst case for incremental checking, since everything attacked is old.
            report, verifier_state = incremental.check(env.svc, incremental.VerifierState(),
                                                       check_files=False)
            assert report.ok, report.findings
        env.close()  # the attacker works on the files, not through our connection
        description = "no attack"
        if attack is not None:
            target = Target(env.db_path, env.storage_dir, env.checkpoint_path,
                            audit_key=env.audit_key, checkpoint_key=env.checkpoint_key,
                            snapshot_dir=str(snapshot) if snapshot else None)
            rng = random.Random(f"{attack.id}:{seed}")
            try:
                description = attack.func(target, rng)
            except AttackNotApplicable as exc:
                return TrialResult(attack_id, seed, str(exc), applicable=False)
            finally:
                close_connections()
        svc = env.open()
        result = TrialResult(attack_id, seed, description)
        for name, options in variants.items():
            options = dict(options)
            if options.pop("anchored_digests", False):
                findings = anchored.check_registry(svc, registry)
            elif options.pop("incremental", False):
                findings = incremental.check(
                    svc, verifier_state, sample=options.pop("sample", 0),
                    rng=random.Random(f"sample:{attack_id}:{seed}"))[0].findings
            elif options.pop("immutable_checkpoints", False):
                if attack_id in anchored.PREVENTED_BY_IMMUTABLE_STORE:
                    result.detected[name], result.layers[name] = None, []
                    result.codes[name] = ["PREVENTED"]
                    continue
                mutable, svc.checkpoints = svc.checkpoints, anchored.immutable_store(
                    anchor_path, env.checkpoint_key)
                try:
                    findings = run_system_check(svc, record=False, **options).findings
                finally:
                    svc.checkpoints = mutable
            else:
                findings = run_system_check(svc, record=False, **options).findings
            result.detected[name] = bool(findings)
            result.layers[name] = sorted({f.layer for f in findings})
            result.codes[name] = sorted({f.code for f in findings})
        return result
    finally:
        env.destroy()
