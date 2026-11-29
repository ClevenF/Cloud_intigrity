"""Phase 5: simulated attacks against every verification variant.

``EXPECTED`` encodes the threat model (docs/threat_model.md): for each attack,
whether each variant must detect it (True), must NOT detect it (False: a
documented limitation), or may or may not depending on which record the
attack happens to hit (None: measured in the experiments, not asserted).
X marks an attack that cannot be carried out against that variant's
deployment (V3A's checkpoint store is immutable), so no outcome is recorded.
BA emulates the base paper's anchored digests; see experiments/anchored.py.
Checkpoint interval is 1 here; the experiments also vary it.
"""
import pytest

from experiments.attacks import ATTACKS
from experiments.detection import VARIANTS, run_trial

Y, N, P, X = True, False, None, "prevented"

EXPECTED = {
    #                               B0 V1 V2 V3 BA V3A
    "modify_content":               (Y, Y, Y, Y, Y, Y),
    "flip_byte":                    (Y, Y, Y, Y, Y, Y),
    "delete_object":                (Y, Y, Y, Y, Y, Y),
    "swap_objects":                 (Y, Y, Y, Y, Y, Y),
    "substitute_reference":         (N, Y, Y, Y, Y, Y),
    "hide_deletion":                (N, Y, Y, Y, Y, Y),
    "inject_version":               (N, Y, Y, Y, Y, Y),
    "rollback_snapshot":            (N, N, N, Y, Y, Y),
    "modify_record_naive":          (N, Y, Y, Y, N, Y),
    "delete_record_naive":          (N, Y, Y, Y, N, Y),
    "insert_record_naive":          (N, Y, Y, Y, N, Y),
    "reorder_records_naive":        (N, Y, Y, Y, N, Y),
    "truncate_tail":                (N, N, N, Y, N, Y),
    "modify_record_rechained":      (N, N, Y, Y, N, Y),
    "delete_record_rechained":      (N, P, Y, Y, N, Y),
    "append_forged_record":         (N, N, Y, Y, N, Y),
    "reorder_records_rechained":    (N, P, Y, Y, N, Y),
    "substitute_and_rechain":       (N, N, Y, Y, Y, Y),
    "substitute_with_audit_key":    (N, N, N, Y, Y, Y),
    "erase_event_with_audit_key":   (N, P, P, Y, N, Y),
    "tamper_checkpoint":            (N, N, N, Y, N, X),
    "truncate_log_and_checkpoints": (N, P, P, P, N, Y),
    "rollback_and_trim_checkpoints": (N, N, N, N, Y, Y),  # needs a write-once checkpoint store
    "full_rewrite_all_keys":        (N, N, N, N, Y, Y),   # attacker controls every trust anchor
}
SEEDS = (11, 12)


def test_every_attack_has_an_expectation():
    assert set(EXPECTED) == {a.id for a in ATTACKS}


def test_clean_system_has_no_false_positives(tmp_path):
    for seed in SEEDS:
        result = run_trial(None, tmp_path / "t", seed)
        assert not any(result.detected.values()), result.codes


@pytest.mark.parametrize("attack", ATTACKS, ids=[a.id for a in ATTACKS])
def test_attack_detection_matches_threat_model(attack, tmp_path):
    for seed in SEEDS:
        result = run_trial(attack, tmp_path / "t", seed)
        assert result.applicable, result.description
        for variant, expected in zip(VARIANTS, EXPECTED[attack.id], strict=True):
            if expected == X:
                assert result.detected[variant] is None, (attack.id, variant, result.codes[variant])
            elif expected is not None:
                assert result.detected[variant] == expected, (
                    f"{attack.id} seed {seed} {variant}: expected detected={expected}, "
                    f"got {result.codes[variant]} ({result.description})")


def test_checkpoint_interval_leaves_a_window(tmp_path):
    """With interval > 1, truncating only unanchored records goes undetected."""
    from experiments.attacks import ATTACKS_BY_ID
    outcomes = {run_trial(ATTACKS_BY_ID["truncate_tail"], tmp_path / "t", seed,
                          interval=50).detected["V3"] for seed in range(4)}
    assert False in outcomes  # some truncations fall inside the unanchored window
