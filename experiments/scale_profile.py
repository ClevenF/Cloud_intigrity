"""Where does an incremental check spend its time at 10^6 records?

Diagnostic for the scale timing (experiments/scale.py): builds one system the
same way (1,000 files, checkpoint every 10 records), keeps it on disk with its
keys and verifier states, and then times each step of an incremental check
separately, so that the step whose cost grows with the log size is visible.

Usage:
  python -m experiments.scale_profile build DIR [--records N]
  python -m experiments.scale_profile profile DIR [--delta 100] [--reps 3]
"""
import argparse
import copy
import cProfile
import io
import json
import pstats
import random
import sys
import time
from pathlib import Path

from app import db, incremental, versioning
from app.checks import check_metadata, replay_records

from .env import Env
from .scale import DELTAS, bulk, head_seq, log


def build(root, records, files=1000, every=10):
    env = Env(root, interval=every)
    svc = env.open()
    rng = random.Random(42)
    file_ids = []
    for i in range(files):
        file_id, _ = versioning.create_file(svc, io.BytesIO(rng.randbytes(1024)), f"f{i}.bin")
        versioning.add_version(svc, file_id, io.BytesIO(rng.randbytes(1024)), f"f{i}.bin")
        file_ids.append(file_id)
    svc.checkpoint_if_due(force=True)
    state, states = incremental.VerifierState(), {}
    targets = sorted({records - d for d in DELTAS} | {records})
    step = max(records // 20, 1)
    for target in targets:
        while head_seq(svc) < target:
            bulk(svc, file_ids, min(step, target - head_seq(svc)), every)
            log(f"  {head_seq(svc)} records")
        report, state = incremental.check(svc, state, check_files=False)
        assert report.ok, report.findings[:3]
        states[str(target)] = state.to_json()
    (root / "profile_meta.json").write_text(json.dumps({
        "audit_key": env.audit_key.hex(), "checkpoint_key": env.checkpoint_key.hex(),
        "interval": every, "records": records, "states": states}), encoding="utf-8")
    env.close()


def timed(fn):
    t = time.perf_counter()
    result = fn()
    return (time.perf_counter() - t) * 1000, result


def profile(root, delta, reps):
    meta = json.loads((root / "profile_meta.json").read_text(encoding="utf-8"))
    env = Env(root, interval=meta["interval"], audit_key=bytes.fromhex(meta["audit_key"]),
              checkpoint_key=bytes.fromhex(meta["checkpoint_key"]))
    svc = env.open()
    conn = svc.conn
    state = incremental.VerifierState.from_json(meta["states"][str(meta["records"] - delta)])
    print(f"records {head_seq(svc)}, state at {state.seq}, delta {delta}")
    steps = {
        "audit_record(s)": lambda: db.audit_record(conn, state.seq),
        "count_upto(s)": lambda: db.count_audit_records_upto(conn, state.seq),
        "verify_chain(from s)": lambda: svc.audit.verify_chain(
            conn, start=(state.seq, state.record_hash)),
        "deepcopy(state)": lambda: (copy.deepcopy(state.files), copy.deepcopy(state.versions)),
        "replay(new)": lambda: replay_records(
            svc, db.iter_audit_records(conn, after_seq=state.seq),
            copy.deepcopy(state.files), copy.deepcopy(state.versions), True),
        "checkpoints.verify(from)": lambda: svc.checkpoints.verify(
            conn, interval=svc.checkpoint_interval, start=state.checkpoint),
        "whole incremental.check": lambda: incremental.check(svc, state, check_files=False),
    }
    files, versions = copy.deepcopy(state.files), copy.deepcopy(state.versions)
    replayed = replay_records(svc, db.iter_audit_records(conn, after_seq=state.seq), files,
                              versions, True)
    steps["check_metadata(expected)"] = lambda: check_metadata(
        svc, True, expected=(files, versions, replayed))
    for name, fn in steps.items():
        times = [timed(fn)[0] for _ in range(1 + reps)][1:]
        print(f"  {name:28s} " + "  ".join(f"{t:9.1f}" for t in times) + " ms")
    prof = cProfile.Profile()
    prof.enable()
    incremental.check(svc, state, check_files=False)
    prof.disable()
    out = io.StringIO()
    pstats.Stats(prof, stream=out).sort_stats("cumulative").print_stats(25)
    print(out.getvalue())
    env.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("build", "profile"))
    parser.add_argument("dir", type=Path)
    parser.add_argument("--records", type=int, default=1_000_000)
    parser.add_argument("--delta", type=int, default=100)
    parser.add_argument("--reps", type=int, default=3)
    args = parser.parse_args(argv)
    if args.action == "build":
        build(args.dir, args.records)
    else:
        profile(args.dir, args.delta, args.reps)
    return 0


if __name__ == "__main__":
    sys.exit(main())
