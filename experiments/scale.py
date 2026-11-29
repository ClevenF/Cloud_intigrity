"""Scale and incremental verification (journal item J3).

Two parts, both written to experiments/results/scale/:

detection  The detection catalogue (24 attacks, 30 seeds, text and binary
           workloads as in run_all) against V3, V3I (incremental history check
           from the verifier state of a clean check just before the attack) and
           V3I-8 (V3I re-verifying 8 random old records), plus clean systems.

timing     One system with 1,000 files grown to 10^4, 10^5 and 10^6 audit
           records (checkpoint every 10 records, as in the paper's Fig. 3).
           At each size: the full history check versus incremental checks
           after 100, 1,000 and 10,000 new records (with and without sampling),
           and the database, checkpoint-file and verifier-state sizes.

Usage: python -m experiments.scale [--part detection|timing|all] [--quick]
"""
import argparse
import csv
import io
import json
import os
import platform
import random
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from app import db, incremental, versioning
from app.audit import VERIFICATION
from app.checks import run_system_check

from .attacks import ATTACKS
from .detection import run_trial
from .env import Env, remove_tree
from .run_all import BINARY_ATTACKS, attack_target

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "experiments" / "results" / "scale"
VARIANTS = {"V3": {}, "V3I": {"incremental": True}, "V3I-8": {"incremental": True, "sample": 8}}
DELTAS = (100, 1_000, 10_000)
PROFILES = {
    "full": {"trials": 30, "files": 1_000, "sizes": (10_000, 100_000, 1_000_000), "reps": 5,
             "big_reps": 3, "checkpoint_every": 10, "sample": 100},
    "quick": {"trials": 3, "files": 50, "sizes": (2_000, 12_000), "reps": 2, "big_reps": 1,
              "checkpoint_every": 10, "sample": 100},
}


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def timed(fn):
    start = time.perf_counter_ns()
    result = fn()
    return (time.perf_counter_ns() - start) / 1e6, result


# --- detection ---------------------------------------------------------------------

def run_detection(work, trials):
    rows = []
    for attack in list(ATTACKS) + [None]:
        workloads = ["text"] + (["binary"] if attack is None or attack.id in BINARY_ATTACKS else [])
        for workload in workloads:
            for t in range(trials):
                seed = (5000 if attack is None else 1000) + t
                result = run_trial(attack, work / "trial", seed=seed, variants=VARIANTS,
                                   workload={"binary": workload == "binary"})
                for variant in VARIANTS:
                    rows.append({
                        "attack": attack.id if attack else "none",
                        "capability": attack.capability if attack else "-", "workload": workload,
                        "seed": seed, "applicable": result.applicable, "variant": variant,
                        "detected": bool(result.detected.get(variant)),
                        "codes": ";".join(result.codes.get(variant, []))})
        log(f"  {attack.id if attack else 'clean systems'}: done")
    return rows


def detection_tables(rows):
    ok = [r for r in rows if r["applicable"]]
    per_attack = []
    for attack in [a.id for a in ATTACKS] + ["none"]:
        sub = [r for r in ok if r["attack"] == attack]
        row = {"Attack": attack, "Trials": len(sub) // len(VARIANTS)}
        for v in VARIANTS:
            vs = [r for r in sub if r["variant"] == v]
            row[v] = f"{100 * sum(r['detected'] for r in vs) / len(vs):.1f}%" if vs else "n/a"
        per_attack.append(row)
    summary = []
    attacked = [r for r in ok if r["attack"] != "none"]
    for scope, key in (("All attacks", lambda r: True),
                       ("Files or digests", lambda r: attack_target(r) == "Files or digests"),
                       ("History only", lambda r: attack_target(r) == "History only")):
        row = {"Scope": scope}
        for v in VARIANTS:
            vs = [r for r in attacked if r["variant"] == v and key(r)]
            hits = sum(r["detected"] for r in vs)
            row[v] = f"{100 * hits / len(vs):.1f}% ({hits}/{len(vs)})"
        summary.append(row)
    clean = [r for r in ok if r["attack"] == "none"]
    row = {"Scope": "False positives (clean)"}
    for v in VARIANTS:
        vs = [r for r in clean if r["variant"] == v]
        row[v] = f"{sum(r['detected'] for r in vs)}/{len(vs)}"
    summary.append(row)
    return per_attack, summary


# --- timing ------------------------------------------------------------------------

def bulk(svc, file_ids, n, every):
    """Append ``n`` verification records, ``every`` per transaction, then checkpoint."""
    done = 0
    while done < n:
        batch = min(every, n - done)
        with db.transaction(svc.conn):
            for i in range(batch):
                svc.audit.append(svc.conn, VERIFICATION, file_ids[(done + i) % len(file_ids)], 1,
                                 details={"status": "INTACT", "action": "verify"})
        svc.checkpoint_if_due(force=True)
        done += batch


def head_seq(svc):
    return svc.conn.execute("SELECT COALESCE(MAX(seq), 0) FROM audit_log").fetchone()[0]


def run_timing(work, p):
    rows, sizes_rows = [], []
    root = work / "scale"
    remove_tree(root)
    env = Env(root, interval=p["checkpoint_every"])
    svc = env.open()
    rng = random.Random(42)
    file_ids = []
    log(f"  creating {p['files']} files with 2 versions each")
    for i in range(p["files"]):
        file_id, _ = versioning.create_file(svc, io.BytesIO(rng.randbytes(1024)), f"f{i}.bin")
        versioning.add_version(svc, file_id, io.BytesIO(rng.randbytes(1024)), f"f{i}.bin")
        file_ids.append(file_id)
    svc.checkpoint_if_due(force=True)
    state = incremental.VerifierState()
    states = {}

    def grow_to(target):
        nonlocal state
        if head_seq(svc) < target:
            bulk(svc, file_ids, target - head_seq(svc), p["checkpoint_every"])
        report, state = incremental.check(svc, state, check_files=False)
        assert report.ok, report.findings[:3]
        states[head_seq(svc)] = state

    for size in p["sizes"]:
        for delta in sorted(DELTAS, reverse=True):
            if size - delta > head_seq(svc):
                grow_to(size - delta)
        grow_to(size)
        log(f"  {size} records: timing")
        reps = p["big_reps"] if size >= 1_000_000 else p["reps"]
        ops = {"full_history_check": lambda: run_system_check(svc, check_files=False)}
        for delta in DELTAS:
            start_state = states.get(size - delta)
            if start_state is None:
                continue
            ops[f"incremental_{delta}"] = (lambda s=start_state:
                                           incremental.check(svc, s, check_files=False))
            if delta == 1_000:
                ops[f"incremental_{delta}_sample{p['sample']}"] = (
                    lambda s=start_state: incremental.check(svc, s, check_files=False,
                                                            sample=p["sample"],
                                                            rng=random.Random(7)))
        for name, op in ops.items():
            for i in range(1 + reps):  # one warm-up
                ms, result = timed(op)
                report = result[0] if isinstance(result, tuple) else result
                assert report.ok, (name, report.findings[:3])
                if i:
                    rows.append({"records": size, "check": name, "rep": i - 1, "ms": ms})
        svc.conn.execute("PRAGMA wal_checkpoint")
        sizes_rows.append({
            "records": size, "files": p["files"],
            "checkpoints": sum(1 for _ in svc.checkpoints.lines_from()),
            "db_bytes": os.path.getsize(env.db_path),
            "checkpoint_file_bytes": os.path.getsize(env.checkpoint_path),
            "verifier_state_json_bytes": len(json.dumps(state.to_json()).encode())})
        for delta in DELTAS:  # free states that are no longer needed
            states.pop(size - delta, None)
    env.destroy()
    return rows, sizes_rows


def timing_table(rows):
    out = []
    for size in sorted({r["records"] for r in rows}):
        full = statistics.median(r["ms"] for r in rows if r["records"] == size
                                 and r["check"] == "full_history_check")
        for check in sorted({r["check"] for r in rows if r["records"] == size},
                            key=lambda c: (c != "full_history_check", len(c), c)):
            ms = [r["ms"] for r in rows if r["records"] == size and r["check"] == check]
            med = statistics.median(ms)
            out.append({"Audit records": size, "Check": check, "n": len(ms),
                        "Median (ms)": f"{med:.1f}", "Min (ms)": f"{min(ms):.1f}",
                        "Max (ms)": f"{max(ms):.1f}", "Speed-up vs full": f"{full / med:.0f}x"})
    return out


# --- output ------------------------------------------------------------------------

def write_csv(path, rows):
    fields = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def markdown(rows):
    header = list(rows[0])
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(r[h]) for h in header) + " |" for r in rows]
    return "\n".join(lines) + "\n"


def environment(profile, p):
    def git(*args):
        try:
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                                  check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    dirty = git("status", "--porcelain", "--", "app", "experiments", ":!experiments/results")
    return {"run_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "profile": profile,
            "os": platform.platform(), "processor": platform.processor(),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version, "git_commit": git("rev-parse", "--short", "HEAD"),
            "uncommitted_code_changes": bool(dirty), "parameters": p}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scale and incremental verification.")
    parser.add_argument("--part", choices=("detection", "timing", "all"), default="all")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    profile = "quick" if args.quick else "full"
    p = PROFILES[profile]
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="integrity-scale-"))
    started = time.perf_counter()
    env_info = environment(profile, p)
    sections = []
    try:
        if args.part in ("detection", "all"):
            log("Detection with incremental checking")
            rows = run_detection(work, p["trials"])
            write_csv(args.out / "raw_detection.csv", rows)
            per_attack, summary = detection_tables(rows)
            write_csv(args.out / "detection_by_attack.csv", per_attack)
            write_csv(args.out / "detection_summary.csv", summary)
            sections += ["## Detection summary\n\n" + markdown(summary),
                         "## Detection by attack\n\n" + markdown(per_attack)]
        if args.part in ("timing", "all"):
            log("Timing at scale")
            rows, sizes = run_timing(work, p)
            write_csv(args.out / "raw_timing.csv", rows)
            write_csv(args.out / "sizes.csv", sizes)
            table = timing_table(rows)
            write_csv(args.out / "timing.csv", table)
            sections += ["## History verification time\n\n" + markdown(table),
                         "## Sizes\n\n" + markdown(sizes)]
    finally:
        remove_tree(work)
    elapsed = (time.perf_counter() - started) / 60
    env_info["minutes"] = round(elapsed, 1)
    (args.out / f"environment_{args.part}.json").write_text(json.dumps(env_info, indent=2) + "\n",
                                                            encoding="utf-8")
    (args.out / f"summary_{args.part}.md").write_text(
        f"# Scale and incremental verification ({args.part})\n\nGenerated by "
        f"`python -m experiments.scale --part {args.part}{' --quick' if args.quick else ''}` "
        f"in {elapsed:.1f} min. All values are measured.\n\n"
        + markdown([{"Key": k, "Value": json.dumps(v) if isinstance(v, dict) else v}
                    for k, v in env_info.items()])
        + "\n" + "\n".join(sections), encoding="utf-8")
    log(f"Done in {elapsed:.1f} min")
    return 0


if __name__ == "__main__":
    sys.exit(main())
