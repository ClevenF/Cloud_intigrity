"""Incremental verification (app/incremental.py)."""
import io
import json
import random

import pytest

from app import incremental, versioning
from app.checks import run_system_check
from experiments.attacks import ATTACKS
from experiments.detection import run_trial
from experiments.env import build_env

# Attacks on verified history that leave every stored hash, the record count and
# the files unchanged: only a full check (or a lucky sample) finds them.
MISSED_WITHOUT_SAMPLING = {"modify_record_naive", "reorder_records_naive", "tamper_checkpoint"}
# Found by V3I although V3 misses them: the verifier's state is a second anchor.
ONLY_INCREMENTAL = {"rollback_and_trim_checkpoints", "full_rewrite_all_keys"}


@pytest.fixture
def env(tmp_path):
    env, _ = build_env(tmp_path / "sys", seed=7)
    yield env
    env.destroy()


def test_from_empty_state_is_a_full_check(env):
    report, state = incremental.check(env.svc, incremental.VerifierState())
    assert report.ok and run_system_check(env.svc).ok
    head = env.svc.conn.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
    assert state.seq == head and state.checkpoint["seq"] == head
    assert report.audit_records == head


def test_continues_with_only_the_new_records(env):
    _, state = incremental.check(env.svc, incremental.VerifierState())
    file_id, _ = versioning.create_file(env.svc, io.BytesIO(b"new\n"), "new.txt")
    versioning.add_version(env.svc, file_id, io.BytesIO(b"newer\n"), "new.txt")
    report, new_state = incremental.check(env.svc, state)
    assert report.ok
    # FILE_CREATED and VERSION_CREATED for the new file, VERSION_CREATED for v2
    assert report.audit_records == new_state.seq - state.seq == 3
    assert (file_id, 2) in new_state.versions and (file_id, 2) not in state.versions


def test_state_survives_json(env):
    _, state = incremental.check(env.svc, incremental.VerifierState())
    restored = incremental.VerifierState.from_json(json.loads(json.dumps(state.to_json())))
    assert restored == state
    assert incremental.check(env.svc, restored)[0].ok


def test_state_does_not_advance_after_findings(env):
    _, state = incremental.check(env.svc, incremental.VerifierState())
    env.svc.conn.execute("UPDATE versions SET sha256 = ? WHERE id = 1", ("0" * 64,))
    report, after = incremental.check(env.svc, state, check_files=False)
    assert not report.ok and after is state


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_detection_matrix(attack, tmp_path):
    variants = {"V3": {}, "V3I": {"incremental": True},
                "V3I-all": {"incremental": True, "sample": 10**6}}
    result = run_trial(attack, tmp_path / "t", seed=1000, variants=variants)
    assert result.applicable
    expect_v3i = attack.id not in MISSED_WITHOUT_SAMPLING
    assert result.detected["V3I"] is expect_v3i, result.codes["V3I"]
    # Re-verifying every old record finds the in-place edits too.
    assert result.detected["V3I-all"] is (attack.id != "tamper_checkpoint")
    if attack.id in ONLY_INCREMENTAL:
        assert not result.detected["V3"]


def test_clean_system_has_no_findings(tmp_path):
    variants = {"V3I": {"incremental": True}, "V3I-s": {"incremental": True, "sample": 8}}
    for seed in range(1000, 1003):
        result = run_trial(None, tmp_path / "t", seed=seed, variants=variants)
        assert not any(result.detected.values()), result.codes


def test_sampling_size_is_capped(env):
    _, state = incremental.check(env.svc, incremental.VerifierState())
    report, _ = incremental.check(env.svc, state, sample=10**6, rng=random.Random(1))
    assert report.ok
