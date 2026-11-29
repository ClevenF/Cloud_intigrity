"""Concurrent writers (journal item J4).

W writer processes, each with its own database connection, start together and
each perform K operations (create a 4 KiB file, then add versions to it). For
every configuration the run reports throughput, per-operation latency and
failed operations, and then checks the result:

* the full system check (files, metadata, audit chain, checkpoints) is clean;
* the log holds exactly the records of the operations that succeeded (no
  fork, no lost or duplicated record);
* checkpoints are in order and every one matches the log.

Mode ``immediate`` is the framework as built: every write transaction takes
the database write lock before reading the log head (BEGIN IMMEDIATE), and a
checkpoint is appended under that lock. Mode ``deferred`` is a negative
control that takes the lock only at the first write (plain BEGIN), as a naive
implementation would.

Usage: python -m experiments.concurrency [--quick] [--out DIR]
"""
import argparse
import csv
import io
import json
import multiprocessing as mp
import os
import platform
import random
import sqlite3
import statistics
import sys
import tempfile
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "experiments" / "results" / "concurrency"
PROFILES = {
    "full": {"writers": (1, 2, 4, 8), "intervals": (1, 10), "modes": ("immediate", "deferred"),
             "ops": 100, "reps": 3},
    "quick": {"writers": (1, 4), "intervals": (1,), "modes": ("immediate", "deferred"),
              "ops": 20, "reps": 1},
}
RECORDS_PER_OP = {"create": 2, "version": 1}  # FILE_CREATED + VERSION_CREATED; VERSION_CREATED


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


@contextmanager
def _deferred_transaction(conn):
    conn.execute("BEGIN")
    try:
        yield conn
    except BaseException:
        conn.rollback()
        raise
    conn.commit()


def worker(root, audit_key, checkpoint_key, interval, mode, writer_id, ops, barrier, queue):
    """One writer process: K operations through its own connection."""
    try:
        from app import db, versioning
        from app.audit import AuditLog
        from app.checkpoints import CheckpointStore
        from app.services import Services
        from app.storage import LocalObjectStore

        if mode == "deferred":
            db.transaction = _deferred_transaction  # the negative control
        conn = db.connect(os.path.join(root, "db.sqlite3"))
        svc = Services(conn=conn, store=LocalObjectStore(os.path.join(root, "storage")),
                       audit=AuditLog(audit_key),
                       checkpoints=CheckpointStore(os.path.join(root, "checkpoints",
                                                                "checkpoints.jsonl"),
                                                   checkpoint_key),
                       checkpoint_interval=interval)
        rng = random.Random(writer_id)
        results = []
        file_id = None
        barrier.wait()
        for i in range(ops):
            kind = "create" if file_id is None else "version"
            data = io.BytesIO(rng.randbytes(4096))
            start = time.perf_counter()
            error = None
            try:
                if kind == "create":
                    file_id, _ = versioning.create_file(svc, data, f"w{writer_id}.bin")
                else:
                    versioning.add_version(svc, file_id, data, f"w{writer_id}.bin")
            except (sqlite3.Error, OSError) as exc:
                error = f"{type(exc).__name__}: {exc}"
            results.append({"writer": writer_id, "op": i, "kind": kind,
                            "ms": (time.perf_counter() - start) * 1000, "error": error})
        conn.close()
        queue.put(("ok", results))
    except BaseException:
        queue.put(("crash", traceback.format_exc()))


def run_config(work, writers, interval, mode, ops, rep):
    from app import db
    from app.checks import run_system_check
    from app.checkpoints import CheckpointStore
    from experiments.env import Env, remove_tree

    root = work / f"w{writers}-i{interval}-{mode}-{rep}"
    remove_tree(root)
    env = Env(root, interval=interval)
    env.open()  # creates the schema and directories once, before the writers start
    env.close()
    ctx = mp.get_context("spawn")
    barrier, queue = ctx.Barrier(writers + 1), ctx.Queue()
    procs = [ctx.Process(target=worker, args=(str(root), env.audit_key, env.checkpoint_key,
                                              interval, mode, w, ops, barrier, queue))
             for w in range(writers)]
    for p in procs:
        p.start()
    barrier.wait()
    start = time.perf_counter()
    results, crashes = [], []
    for _ in procs:
        status, payload = queue.get(timeout=600)
        (results.extend if status == "ok" else crashes.append)(payload)
    wall = time.perf_counter() - start
    for p in procs:
        p.join(timeout=60)
    if crashes:
        raise RuntimeError(crashes[0])

    svc = env.open()
    report = run_system_check(svc)
    ok_ops = [r for r in results if r["error"] is None]
    expected_records = sum(RECORDS_PER_OP[r["kind"]] for r in ok_ops)
    records = db.count_audit_records(svc.conn)
    cp = CheckpointStore(env.checkpoint_path, env.checkpoint_key).verify(svc.conn)
    summary = {
        "writers": writers, "interval": interval, "mode": mode, "rep": rep,
        "operations": len(results), "failed_operations": len(results) - len(ok_ops),
        "errors": "; ".join(sorted({r["error"].split(":")[0] + ":" + r["error"].split(":", 1)[1][:40]
                                    for r in results if r["error"]})),
        "wall_s": wall, "throughput_ops_s": len(ok_ops) / wall,
        "latency_median_ms": statistics.median(r["ms"] for r in ok_ops) if ok_ops else None,
        "latency_p95_ms": (sorted(r["ms"] for r in ok_ops)[int(0.95 * len(ok_ops)) - 1]
                           if ok_ops else None),
        "audit_records": records, "expected_records": expected_records,
        "records_match": records == expected_records,
        "checkpoints": cp.checkpoints, "checkpoint_findings": len(cp.findings),
        "system_check_ok": report.ok,
        "finding_codes": ";".join(sorted({f.code for f in report.findings})),
    }
    env.destroy()
    return summary, results


def table(summaries):
    out = []
    keys = sorted({(s["mode"], s["interval"], s["writers"]) for s in summaries})
    for mode, interval, writers in keys:
        sub = [s for s in summaries if (s["mode"], s["interval"], s["writers"]) == (mode, interval,
                                                                                    writers)]
        lat = [s["latency_median_ms"] for s in sub if s["latency_median_ms"] is not None]
        p95 = [s["latency_p95_ms"] for s in sub if s["latency_p95_ms"] is not None]
        out.append({
            "Mode": mode, "Interval I": interval, "Writers": writers, "Runs": len(sub),
            "Operations": sum(s["operations"] for s in sub),
            "Failed": sum(s["failed_operations"] for s in sub),
            "Throughput (ops/s, median)": f"{statistics.median(s['throughput_ops_s'] for s in sub):.1f}",
            "Latency median (ms)": f"{statistics.median(lat):.1f}" if lat else "",
            "Latency p95 (ms)": f"{statistics.median(p95):.1f}" if p95 else "",
            "Log matches successful ops": f"{sum(s['records_match'] for s in sub)}/{len(sub)}",
            "Clean system check": f"{sum(s['system_check_ok'] for s in sub)}/{len(sub)}",
            "Errors": "; ".join(sorted({s["errors"] for s in sub if s["errors"]}))[:120],
        })
    return out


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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Concurrent writers.")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    profile = "quick" if args.quick else "full"
    p = PROFILES[profile]
    args.out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(ROOT))
    from experiments.env import remove_tree
    from experiments.scale import environment

    work = Path(tempfile.mkdtemp(prefix="integrity-conc-"))
    started = time.perf_counter()
    env_info = environment(profile, p)
    summaries, raw = [], []
    try:
        for rep in range(p["reps"]):
            for mode in p["modes"]:
                for interval in p["intervals"]:
                    for writers in p["writers"]:
                        s, results = run_config(work, writers, interval, mode, p["ops"], rep)
                        summaries.append(s)
                        raw += [{**r, "mode": mode, "interval": interval, "writers": writers,
                                 "rep": rep} for r in results]
                        log(f"  {mode} I={interval} W={writers} rep {rep}: "
                            f"{s['throughput_ops_s']:.1f} ops/s, failed {s['failed_operations']}, "
                            f"check ok={s['system_check_ok']}, records match={s['records_match']}")
    finally:
        remove_tree(work)
    write_csv(args.out / "raw_operations.csv", raw)
    write_csv(args.out / "runs.csv", summaries)
    tab = table(summaries)
    write_csv(args.out / "summary.csv", tab)
    elapsed = (time.perf_counter() - started) / 60
    env_info["minutes"] = round(elapsed, 1)
    (args.out / "environment.json").write_text(json.dumps(env_info, indent=2) + "\n",
                                               encoding="utf-8")
    (args.out / "summary.md").write_text(
        f"# Concurrent writers\n\nGenerated by `python -m experiments.concurrency"
        f"{' --quick' if args.quick else ''}` in {elapsed:.1f} min "
        f"({platform.platform()}, {os.cpu_count()} logical CPUs). All values are measured.\n\n"
        + markdown(tab), encoding="utf-8")
    log(f"Done in {elapsed:.1f} min")
    return 0


if __name__ == "__main__":
    sys.exit(main())
