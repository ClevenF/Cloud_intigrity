"""Performance and overhead measurements: baseline (B0) vs. full framework (V3).

Methodology (also documented in docs/experiments.md):

* Wall-clock time with ``time.perf_counter_ns`` around exactly the operation
  being measured; setup is excluded.
* Every configuration runs in its own fresh directory. Two warm-up iterations
  are run and discarded before the measured repetitions.
* File contents are generated with a seeded PRNG, so runs are reproducible
  (timings themselves naturally vary between runs and machines).
* Both systems use the same object store, hashing routine and SQLite settings
  (default rollback journal, synchronous=FULL), so differences come from the
  framework's added mechanisms.
* Files are read back while still in the OS page cache in both systems; cold
  cache behaviour is not measured.

Every function returns a list of raw sample dicts; ``summarise`` turns them
into per-configuration statistics.
"""
import gc
import io
import math
import os
import random
import statistics
import time
import tracemalloc

from app import checks, db, versioning
from app.audit import VERIFICATION
from app.diffing import compare_bytes
from app.integrity import verify_object

from .baseline import BaselineSystem
from .env import Env, edit_text, random_text, remove_tree

KiB = 1024
MiB = 1024 * KiB
WARMUP = 2


def _payload(rng, size, text=False):
    if text:
        data = random_text(rng, max(1, size // 60))
        return (data * (size // len(data) + 1))[:size]
    return rng.randbytes(size)


def _timed(fn):
    start = time.perf_counter_ns()
    result = fn()
    return (time.perf_counter_ns() - start) / 1e6, result


def _framework(root, interval=1, checkpoints=True):
    env = Env(root, interval=interval, checkpoints_enabled=checkpoints)
    env.open()
    return env


# --- latency of the main operations --------------------------------------------

def measure_upload(root, sizes, reps, seed=1):
    rows = []
    for size in sizes:
        for system in ("baseline", "framework"):
            path = root / f"upload-{system}-{size}"
            rng = random.Random(f"{seed}:{size}")
            target = BaselineSystem(str(path)) if system == "baseline" else _framework(path)
            for i in range(WARMUP + reps):
                data = _payload(rng, size)
                if system == "baseline":
                    ms, _ = _timed(lambda: target.upload(io.BytesIO(data)))
                else:
                    ms, _ = _timed(lambda: versioning.create_file(target.svc, io.BytesIO(data), "f.bin"))
                if i >= WARMUP:
                    rows.append({"experiment": "upload", "system": system, "size_bytes": size,
                                 "rep": i - WARMUP, "ms": ms})
            target.close()
            remove_tree(path)
    return rows


def measure_update(root, sizes, reps, seed=2):
    """Baseline overwrites in place; the framework appends a new version."""
    rows = []
    for size in sizes:
        for system in ("baseline", "framework"):
            path = root / f"update-{system}-{size}"
            rng = random.Random(f"{seed}:{size}")
            if system == "baseline":
                target = BaselineSystem(str(path))
                file_id = target.upload(io.BytesIO(_payload(rng, size)))
            else:
                target = _framework(path)
                file_id, _ = versioning.create_file(target.svc, io.BytesIO(_payload(rng, size)), "f")
            for i in range(WARMUP + reps):
                data = _payload(rng, size)
                if system == "baseline":
                    ms, _ = _timed(lambda: target.update(file_id, io.BytesIO(data)))
                else:
                    ms, _ = _timed(lambda: versioning.add_version(target.svc, file_id,
                                                                  io.BytesIO(data), "f"))
                if i >= WARMUP:
                    rows.append({"experiment": "update", "system": system, "size_bytes": size,
                                 "rep": i - WARMUP, "ms": ms})
            target.close()
            remove_tree(path)
    return rows


def measure_verify(root, sizes, reps, seed=3):
    """Verification of one stored version, with results recorded.

    ``hash_only`` is the bare re-hash (no bookkeeping) for reference.
    """
    rows = []
    for size in sizes:
        rng = random.Random(f"{seed}:{size}")
        data = _payload(rng, size)
        base = BaselineSystem(str(root / f"verify-baseline-{size}"))
        base_id = base.upload(io.BytesIO(data))
        fw = _framework(root / f"verify-framework-{size}")
        fw_id, _ = versioning.create_file(fw.svc, io.BytesIO(data), "f")
        versions = db.live_versions(fw.svc.conn, fw_id)
        path = fw.svc.store.path_for(versions[0]["object_id"])
        ops = {
            "baseline": lambda: base.verify(base_id),
            "framework": lambda: versioning.verify_versions(fw.svc, versions),
            "hash_only": lambda: verify_object(path, versions[0]["sha256"]),
        }
        for system, op in ops.items():
            for i in range(WARMUP + reps):
                ms, _ = _timed(op)
                if i >= WARMUP:
                    rows.append({"experiment": "verify", "system": system, "size_bytes": size,
                                 "rep": i - WARMUP, "ms": ms})
        base.close()
        fw.close()
        remove_tree(root / f"verify-baseline-{size}")
        remove_tree(root / f"verify-framework-{size}")
    return rows


def measure_version_scaling(root, counts, reps, size=64 * KiB, seed=4):
    """Time to verify a file that has k stored versions (all are re-hashed)."""
    rows = []
    rng = random.Random(seed)
    for k in counts:
        path = root / f"versions-{k}"
        fw = _framework(path)
        content = _payload(rng, size, text=True)
        file_id, _ = versioning.create_file(fw.svc, io.BytesIO(content), "f.txt")
        for _ in range(k - 1):
            content = edit_text(rng, content)
            versioning.add_version(fw.svc, file_id, io.BytesIO(content), "f.txt")
        versions = db.live_versions(fw.svc.conn, file_id)
        for i in range(WARMUP + reps):
            ms, _ = _timed(lambda: versioning.verify_versions(fw.svc, versions))
            if i >= WARMUP:
                rows.append({"experiment": "version_scaling", "system": "framework",
                             "versions": k, "size_bytes": size, "rep": i - WARMUP, "ms": ms})
        fw.close()
        remove_tree(path)
    return rows


def _bulk_log(env, n, checkpoint_every):
    """Append ``n`` verification records, checkpointing every ``checkpoint_every``."""
    svc = env.svc
    done = 0
    while done < n:
        batch = min(checkpoint_every, n - done)
        with db.transaction(svc.conn):
            for _ in range(batch):
                svc.audit.append(svc.conn, VERIFICATION, "f" * 32, 1,
                                 details={"status": "INTACT", "action": "verify"})
        svc.checkpoint_if_due(force=True)
        done += batch


def measure_chain_scaling(root, record_counts, reps, checkpoint_every=10):
    """Audit-history verification time as the log grows."""
    rows = []
    for n in record_counts:
        path = root / f"chain-{n}"
        env = _framework(path)
        _bulk_log(env, n, checkpoint_every)
        svc = env.svc
        ops = {
            "hash_chain_only": lambda: svc.audit.verify_chain(svc.conn, use_hmac=False),
            "hash_chain_hmac": lambda: svc.audit.verify_chain(svc.conn, use_hmac=True),
            "checkpoints": lambda: svc.checkpoints.verify(svc.conn),
            "full_history_check": lambda: checks.run_system_check(svc, check_files=False),
        }
        for name, op in ops.items():
            for i in range(1 + reps):  # one warm-up for these longer operations
                ms, _ = _timed(op)
                if i >= 1:
                    rows.append({"experiment": "chain_scaling", "system": name, "records": n,
                                 "checkpoints": math.ceil(n / checkpoint_every),
                                 "rep": i - 1, "ms": ms})
        env.close()
        remove_tree(path)
    return rows


def measure_append_overhead(root, reps):
    """Cost of recording one event, per configuration (one transaction each)."""
    rows = []
    configs = [("baseline_row", None), ("audit_no_checkpoint", 0), ("audit_cp_interval_100", 100),
               ("audit_cp_interval_10", 10), ("audit_cp_interval_1", 1)]
    for name, interval in configs:
        path = root / f"append-{name}"
        if interval is None:
            base = BaselineSystem(str(path))
            file_id = base.upload(io.BytesIO(b"x"))

            def op():
                with db.transaction(base.conn):
                    base.conn.execute(
                        "INSERT INTO verifications (file_id, verified_at, status, observed_sha256,"
                        " duration_ms) VALUES (?, ?, 'INTACT', ?, 0)",
                        (file_id, db.utc_now(), "0" * 64))
            closer = base
        else:
            env = _framework(path, interval=max(interval, 1), checkpoints=interval != 0)
            svc = env.svc

            def op():
                with svc.write():
                    svc.audit.append(svc.conn, VERIFICATION, "f" * 32, 1,
                                     details={"status": "INTACT", "action": "verify"})
            closer = env
        for i in range(WARMUP + reps):
            ms, _ = _timed(op)
            if i >= WARMUP:
                rows.append({"experiment": "append_overhead", "system": name, "rep": i - WARMUP,
                             "ms": ms})
        closer.close()
        remove_tree(path)
    return rows


def measure_diff(root, sizes, reps, seed=5):
    rows = []
    rng = random.Random(seed)
    for size in sizes:
        old = _payload(rng, size, text=True)
        lines = old.decode("ascii").splitlines(keepends=True)
        edited = list(lines)
        for i in rng.sample(range(len(edited)), max(1, len(edited) // 100)):
            edited[i] = "changed " + edited[i]
        cases = {"1pct_lines_changed": "".join(edited).encode("ascii"),
                 "all_lines_changed": "".join("X" + line for line in lines).encode("ascii")}
        for case, new in cases.items():
            # Guard: a size over the text-diff limit would silently time the
            # whole-file fallback instead of a diff.
            if compare_bytes(old, new).mode != "text":
                raise ValueError(f"{case} at {size} bytes exceeds the text-diff limit")
            for i in range(WARMUP + reps):
                ms, _ = _timed(lambda: compare_bytes(old, new))
                if i >= WARMUP:
                    rows.append({"experiment": "diff", "system": case, "size_bytes": len(old),
                                 "rep": i - WARMUP, "ms": ms})
    return rows


# --- storage and memory ------------------------------------------------------

def _db_bytes(conn):
    page_count = conn.execute("PRAGMA page_count").fetchone()[0]
    return page_count * conn.execute("PRAGMA page_size").fetchone()[0]


def measure_storage(root, files=200, records=10_000, versions=10, seed=6):
    """Metadata, audit-log, checkpoint and version storage overhead (bytes)."""
    rows = []
    rng = random.Random(seed)

    # Metadata per stored file: one 1 KiB upload + one recorded verification each.
    base = BaselineSystem(str(root / "storage-baseline"))
    empty = _db_bytes(base.conn)
    for _ in range(files):
        base.verify(base.upload(io.BytesIO(_payload(rng, KiB))))
    rows.append({"metric": "metadata_bytes_per_file", "system": "baseline",
                 "value": (_db_bytes(base.conn) - empty) / files})
    base.close()

    fw = _framework(root / "storage-framework")
    empty = _db_bytes(fw.svc.conn)
    for _ in range(files):
        file_id, _ = versioning.create_file(fw.svc, io.BytesIO(_payload(rng, KiB)), "f.bin")
        versioning.verify_versions(fw.svc, db.live_versions(fw.svc.conn, file_id))
    cp_bytes = os.path.getsize(fw.checkpoint_path)
    rows.append({"metric": "metadata_bytes_per_file", "system": "framework",
                 "value": (_db_bytes(fw.svc.conn) - empty + cp_bytes) / files})
    rows.append({"metric": "audit_records_per_file", "system": "framework",
                 "value": db.count_audit_records(fw.svc.conn) / files})
    fw.close()

    # Audit records and checkpoints in isolation.
    env = _framework(root / "storage-log")
    empty = _db_bytes(env.svc.conn)
    _bulk_log(env, records, checkpoint_every=10)
    rows.append({"metric": "db_bytes_per_audit_record", "system": "framework",
                 "value": (_db_bytes(env.svc.conn) - empty) / records})
    logical = env.svc.conn.execute(
        "SELECT AVG(8 + LENGTH(event_id) + LENGTH(event_type) + COALESCE(LENGTH(file_id), 0) + 8"
        " + LENGTH(timestamp) + LENGTH(details) + LENGTH(prev_hash) + LENGTH(record_hash)"
        " + LENGTH(hmac)) FROM audit_log").fetchone()[0]
    rows.append({"metric": "logical_bytes_per_audit_record", "system": "framework",
                 "value": logical})
    lines = env.svc.checkpoints.read_lines()
    rows.append({"metric": "bytes_per_checkpoint", "system": "framework",
                 "value": os.path.getsize(env.checkpoint_path) / len(lines)})
    env.close()

    # Version storage: full copies (no deduplication or delta encoding).
    env = _framework(root / "storage-versions")
    content = _payload(rng, 64 * KiB, text=True)
    file_id, _ = versioning.create_file(env.svc, io.BytesIO(content), "f.txt")
    for _ in range(versions - 1):
        content = edit_text(rng, content)
        versioning.add_version(env.svc, file_id, io.BytesIO(content), "f.txt")
    stored = sum(v["size_bytes"] for v in db.live_versions(env.svc.conn, file_id))
    rows.append({"metric": f"stored_bytes_ratio_{versions}_versions", "system": "framework",
                 "value": stored / db.current_version(env.svc.conn, file_id)["size_bytes"]})
    rows.append({"metric": f"stored_bytes_ratio_{versions}_versions", "system": "baseline",
                 "value": 1.0})
    env.close()
    for name in ("storage-baseline", "storage-framework", "storage-log", "storage-versions"):
        remove_tree(root / name)
    return rows


def _peak_kib(fn):
    gc.collect()
    tracemalloc.start()
    try:
        fn()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak / KiB


def measure_memory(root, big=32 * MiB, records=10_000, seed=7):
    """Peak Python-heap allocation (tracemalloc) of the main operations."""
    rng = random.Random(seed)
    rows = []
    env = _framework(root / "memory")
    data = _payload(rng, big)
    rows.append({"operation": f"upload_{big // MiB}MiB", "peak_kib": _peak_kib(
        lambda: versioning.create_file(env.svc, io.BytesIO(data), "big.bin"))})
    del data
    version = db.live_versions(env.svc.conn)[0]
    path = env.svc.store.path_for(version["object_id"])
    rows.append({"operation": f"verify_{big // MiB}MiB", "peak_kib": _peak_kib(
        lambda: verify_object(path, version["sha256"]))})
    _bulk_log(env, records, checkpoint_every=100)
    rows.append({"operation": f"verify_chain_{records}_records", "peak_kib": _peak_kib(
        lambda: env.svc.audit.verify_chain(env.svc.conn))})
    rows.append({"operation": f"full_history_check_{records}_records", "peak_kib": _peak_kib(
        lambda: checks.run_system_check(env.svc, check_files=False))})
    text = _payload(rng, 512 * KiB, text=True)
    edited = text.replace(b"audit", b"AUDIT", 50)
    rows.append({"operation": "diff_512KiB_text", "peak_kib": _peak_kib(
        lambda: compare_bytes(text, edited))})
    env.close()
    remove_tree(root / "memory")
    return rows


# --- statistics -------------------------------------------------------------

def summarise(rows, keys):
    """Group raw samples by ``keys`` and compute n, mean, median, std, p95, min, max (ms)."""
    groups = {}
    for row in rows:
        groups.setdefault(tuple(row[k] for k in keys), []).append(row["ms"])
    out = []
    for key, values in groups.items():
        values.sort()
        p95 = values[min(len(values) - 1, math.ceil(0.95 * len(values)) - 1)]
        out.append({**dict(zip(keys, key)), "n": len(values),
                    "mean_ms": statistics.fmean(values), "median_ms": statistics.median(values),
                    "std_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
                    "p95_ms": p95, "min_ms": values[0], "max_ms": values[-1]})
    return out
