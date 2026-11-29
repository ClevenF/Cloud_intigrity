"""Run every experiment and write raw data, summary tables, a Markdown summary and figures.

Usage (from the project root, virtual environment active):

    python -m experiments.run_all            # full run (about 15-30 minutes)
    python -m experiments.run_all --quick    # reduced repetitions (a few minutes)

Outputs go to experiments/results/ (overwritten on each run):

    environment.json   machine, Python/SQLite versions, git commit, parameters
    raw/*.csv          every individual measurement and trial
    tables/*.csv       summaries (also shown on the web UI's Results page)
    summary.md         all tables in Markdown, for the paper
    figures/*.png      charts drawn from raw/
"""
import argparse
import csv
import ctypes
import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import performance as perf
from . import plots
from .attacks import ATTACKS, ATTACKS_BY_ID
from .detection import VARIANT_TITLES, VARIANTS, run_trial
from .env import remove_tree

KiB, MiB = 1024, 1024 * 1024
PROJECT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = PROJECT / "experiments" / "results"

PROFILES = {
    "full": {
        "detection_trials": 30, "interval_trials": 30, "intervals": [1, 2, 5, 10, 20, 50],
        "sizes": [1 * KiB, 16 * KiB, 256 * KiB, 1 * MiB, 8 * MiB, 32 * MiB], "latency_reps": 30,
        "version_counts": [1, 2, 5, 10, 20, 50], "version_reps": 20,
        "chain_records": [100, 1_000, 10_000, 50_000], "chain_reps": 10,
        "append_reps": 300, "diff_sizes": [16 * KiB, 64 * KiB, 256 * KiB, 448 * KiB],
        "diff_reps": 20, "storage_files": 200, "storage_records": 10_000,
        "memory_big": 32 * MiB, "memory_records": 10_000,
    },
    "quick": {
        "detection_trials": 5, "interval_trials": 8, "intervals": [1, 5, 20, 50],
        "sizes": [1 * KiB, 256 * KiB, 8 * MiB], "latency_reps": 5,
        "version_counts": [1, 5, 10], "version_reps": 5,
        "chain_records": [100, 1_000, 5_000], "chain_reps": 3,
        "append_reps": 50, "diff_sizes": [16 * KiB, 128 * KiB], "diff_reps": 3,
        "storage_files": 50, "storage_records": 2_000, "memory_big": 8 * MiB,
        "memory_records": 2_000,
    },
    "smoke": {  # used by the automated tests; numbers are not meaningful
        "detection_trials": 1, "interval_trials": 1, "intervals": [1, 50],
        "sizes": [1 * KiB, 64 * KiB], "latency_reps": 2,
        "version_counts": [1, 3], "version_reps": 2, "chain_records": [50, 200], "chain_reps": 1,
        "append_reps": 5, "diff_sizes": [4 * KiB], "diff_reps": 1, "storage_files": 5,
        "storage_records": 100, "memory_big": 1 * MiB, "memory_records": 100,
    },
}

BINARY_ATTACKS = ("modify_content", "flip_byte", "delete_object", "swap_objects",
                  "substitute_reference")
INTERVAL_ATTACKS = ("truncate_tail", "rollback_snapshot", "substitute_with_audit_key",
                    "erase_event_with_audit_key")
# Attacks that break an assumption the full framework (V3) relies on; see docs/threat_model.md.
OUT_OF_SCOPE_V3 = ("truncate_log_and_checkpoints", "rollback_and_trim_checkpoints",
                   "full_rewrite_all_keys")

# Attacks whose end state differs from the authorised one in a file's contents, its
# reference digest or its set of versions (every A1/A2 attack and these). All others
# alter only the history (audit log, checkpoints), which BA has no record of.
FILE_TARGET_BEYOND_A2 = ("substitute_and_rechain", "substitute_with_audit_key",
                         "rollback_and_trim_checkpoints", "full_rewrite_all_keys")


def attack_target(row):
    if row["capability"] in ("A1", "A2") or row["attack"] in FILE_TARGET_BEYOND_A2:
        return "Files or digests"
    return "History only"


def log(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def write_csv(path, rows, fields=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fields = fields or (list(rows[0].keys()) if rows else [])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def total_ram_bytes():
    if sys.platform == "win32":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        status = MemoryStatus()
        status.dwLength = ctypes.sizeof(MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return status.ullTotalPhys
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None


def environment(profile_name, params):
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=PROJECT,
                                capture_output=True, text=True, timeout=10).stdout.strip() or None
        # Code only: the results folder is rewritten by this very run.
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "app", "experiments",
                                     ":!experiments/results"],
                                    cwd=PROJECT, capture_output=True, text=True,
                                    timeout=10).stdout.strip())
    except (OSError, subprocess.SubprocessError):
        commit, dirty = None, None
    ram = total_ram_bytes()
    return {
        "run_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "profile": profile_name,
        "os": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "logical_cpus": os.cpu_count(),
        "ram_gib": round(ram / 2**30, 1) if ram else None,
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "git_commit": commit,
        "uncommitted_code_changes": dirty,
        "parameters": json.dumps(params, separators=(",", ":")),
    }


# --- detection -----------------------------------------------------------------

def run_detection(work, params, raw_rows):
    trials = params["detection_trials"]
    for attack in ATTACKS:
        workloads = ["text"] + (["binary"] if attack.id in BINARY_ATTACKS else [])
        for workload in workloads:
            for t in range(trials):
                result = run_trial(attack, work / "trial", seed=1000 + t,
                                   workload={"binary": workload == "binary"})
                for variant in VARIANTS:
                    outcome = result.detected.get(variant, False)
                    raw_rows.append({  # outcome None: attack impossible against this variant
                        "attack": attack.id, "capability": attack.capability, "workload": workload,
                        "seed": 1000 + t, "applicable": result.applicable and outcome is not None,
                        "variant": variant, "detected": bool(outcome),
                        "layers": ";".join(result.layers.get(variant, [])),
                        "codes": ";".join(result.codes.get(variant, [])),
                        "description": result.description})
        log(f"  {attack.id}: done")
    for workload in ("text", "binary"):
        for t in range(trials):
            result = run_trial(None, work / "trial", seed=5000 + t,
                               workload={"binary": workload == "binary"})
            for variant in VARIANTS:
                raw_rows.append({
                    "attack": "none", "capability": "-", "workload": workload, "seed": 5000 + t,
                    "applicable": True, "variant": variant, "detected": result.detected[variant],
                    "layers": ";".join(result.layers[variant]),
                    "codes": ";".join(result.codes[variant]), "description": "clean system"})


def run_interval_sweep(work, params, raw_rows):
    for attack_id in INTERVAL_ATTACKS:
        attack = ATTACKS_BY_ID[attack_id]
        for interval in params["intervals"]:
            for t in range(params["interval_trials"]):
                result = run_trial(attack, work / "trial", seed=2000 + t, interval=interval,
                                   variants={"V3": {}})
                raw_rows.append({"attack": attack_id, "interval": interval, "seed": 2000 + t,
                                 "applicable": result.applicable,
                                 "detected": result.detected.get("V3", False),
                                 "codes": ";".join(result.codes.get("V3", []))})
        log(f"  interval sweep {attack_id}: done")


def _pct(hits, total):
    return f"{100 * hits / total:.1f}% ({hits}/{total})" if total else "n/a"


def detection_tables(rows, interval_rows):
    applicable = [r for r in rows if r["applicable"] in (True, "True")]
    detected = lambda r: r["detected"] in (True, "True")  # noqa: E731
    table = []
    for attack in ATTACKS:
        for workload in ("text", "binary"):
            subset = [r for r in applicable if r["attack"] == attack.id and r["workload"] == workload]
            if not subset:
                continue
            row = {"Attack": attack.title, "ID": attack.id, "Capability": attack.capability,
                   "Workload": workload}
            for v in VARIANTS:
                vs = [r for r in subset if r["variant"] == v]
                row[v] = _pct(sum(map(detected, vs)), len(vs)) if vs else "prevented"
            v3_layers = Counter(layer for r in subset if r["variant"] == "V3" and detected(r)
                                for layer in r["layers"].split(";") if layer)
            row["V3 detecting layers"] = ", ".join(f"{k} ({n})" for k, n in v3_layers.most_common())
            skipped = len({r["seed"] for r in rows if r["attack"] == attack.id and r["variant"] == "B0"
                           and r["workload"] == workload and r["applicable"] in (False, "False")})
            row["Not applicable"] = skipped
            table.append(row)

    fp = []
    for workload in ("text", "binary"):
        clean = [r for r in applicable if r["attack"] == "none" and r["workload"] == workload]
        for v in VARIANTS:
            vs = [r for r in clean if r["variant"] == v]
            fp.append({"Workload": workload, "Variant": v, "Variant description": VARIANT_TITLES[v],
                       "Clean trials": len(vs), "False positives": sum(map(detected, vs)),
                       "False-positive rate": _pct(sum(map(detected, vs)), len(vs))})

    confusion = []
    attacked = [r for r in applicable if r["attack"] != "none"]
    for v in VARIANTS:
        vs = [r for r in attacked if r["variant"] == v]
        hits = sum(map(detected, vs))
        confusion.append({"Variant": v, "Scope": "all attacks", "Attack trials": len(vs),
                          "Detected (TP)": hits, "Missed (FN)": len(vs) - hits,
                          "Detection rate": _pct(hits, len(vs))})
    in_scope = [r for r in attacked if r["variant"] == "V3" and r["attack"] not in OUT_OF_SCOPE_V3]
    hits = sum(map(detected, in_scope))
    confusion.append({"Variant": "V3", "Scope": "within V3 threat model",
                      "Attack trials": len(in_scope), "Detected (TP)": hits,
                      "Missed (FN)": len(in_scope) - hits, "Detection rate": _pct(hits, len(in_scope))})

    by_capability = []
    for capability in ("A1", "A2", "A3", "A4", "C", "A5"):
        row = {"Capability": capability}
        for v in VARIANTS:
            vs = [r for r in attacked if r["capability"] == capability and r["variant"] == v]
            row[v] = _pct(sum(map(detected, vs)), len(vs))
        by_capability.append(row)
    for target in ("Files or digests", "History only"):
        row = {"Capability": target}
        for v in VARIANTS:
            vs = [r for r in attacked if attack_target(r) == target and r["variant"] == v]
            row[v] = _pct(sum(map(detected, vs)), len(vs))
        by_capability.append(row)

    sweep = []
    for attack_id in INTERVAL_ATTACKS:
        for interval in sorted({int(r["interval"]) for r in interval_rows}):
            vs = [r for r in interval_rows if r["attack"] == attack_id
                  and int(r["interval"]) == interval and r["applicable"] in (True, "True")]
            sweep.append({"Attack": ATTACKS_BY_ID[attack_id].title, "Checkpoint interval": interval,
                          "V3 detection": _pct(sum(map(detected, vs)), len(vs))})
    return table, fp, confusion, by_capability, sweep


# --- performance tables --------------------------------------------------------------

def _fmt(x, digits=3):
    return f"{x:.{digits}f}"


def latency_tables(latency_rows):
    summary = perf.summarise(latency_rows, ["experiment", "size_bytes", "system"])
    summary.sort(key=lambda r: (r["experiment"], int(r["size_bytes"]), r["system"]))
    table = [{"Operation": r["experiment"], "Size": plots._size_label(r["size_bytes"]),
              "System": r["system"], "n": r["n"], "Median (ms)": _fmt(r["median_ms"]),
              "Mean (ms)": _fmt(r["mean_ms"]), "Std (ms)": _fmt(r["std_ms"]),
              "p95 (ms)": _fmt(r["p95_ms"])} for r in summary]
    index = {(r["experiment"], r["size_bytes"], r["system"]): r for r in summary}
    overhead = []
    for (experiment, size, system), r in sorted(index.items(), key=lambda kv: (kv[0][0], int(kv[0][1]))):
        if system != "framework":
            continue
        base = index.get((experiment, size, "baseline"))
        if base:
            overhead.append({"Operation": experiment, "Size": plots._size_label(size),
                             "Baseline median (ms)": _fmt(base["median_ms"]),
                             "Framework median (ms)": _fmt(r["median_ms"]),
                             "Added (ms)": _fmt(r["median_ms"] - base["median_ms"]),
                             "Ratio": f"{r['median_ms'] / base['median_ms']:.2f}x"})
    return table, overhead


def simple_table(rows, keys, rename):
    summary = perf.summarise(rows, keys)
    summary.sort(key=lambda r: tuple(r[k] if not str(r[k]).isdigit() else int(r[k]) for k in keys))
    return [{**{rename.get(k, k): r[k] for k in keys}, "n": r["n"],
             "Median (ms)": _fmt(r["median_ms"]), "Mean (ms)": _fmt(r["mean_ms"]),
             "p95 (ms)": _fmt(r["p95_ms"])} for r in summary]


def markdown_table(rows):
    if not rows:
        return "_no data_\n"
    header = list(rows[0].keys())
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(r[h]) for h in header) + " |" for r in rows]
    return "\n".join(lines) + "\n"


# --- main ----------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Run all experiments.")
    parser.add_argument("--quick", action="store_true", help="fewer repetitions (a few minutes)")
    parser.add_argument("--profile", choices=sorted(PROFILES), help=argparse.SUPPRESS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="results directory")
    parser.add_argument("--skip-detection", action="store_true")
    parser.add_argument("--skip-performance", action="store_true")
    args = parser.parse_args(argv)
    profile = args.profile or ("quick" if args.quick else "full")
    params = PROFILES[profile]
    out = args.out
    for sub in ("raw", "tables", "figures"):
        remove_tree(out / sub)
        (out / sub).mkdir(parents=True)
    work = Path(tempfile.mkdtemp(prefix="integrity-exp-"))
    started = time.perf_counter()
    log(f"Profile '{profile}', results in {out}, scratch in {work}")
    env_info = environment(profile, params)
    with open(out / "environment.json", "w", encoding="utf-8") as fh:
        json.dump(env_info, fh, indent=2)

    tables, md = {}, []
    try:
        if not args.skip_detection:
            log("Detection experiments")
            detection_rows, interval_rows = [], []
            run_detection(work, params, detection_rows)
            run_interval_sweep(work, params, interval_rows)
            write_csv(out / "raw" / "detection.csv", detection_rows)
            write_csv(out / "raw" / "interval_sweep.csv", interval_rows)
            det, fp, confusion, by_cap, sweep = detection_tables(detection_rows, interval_rows)
            tables.update({"01_detection_rates": det, "02_false_positives": fp,
                           "03_detection_summary": confusion, "04_detection_by_capability": by_cap,
                           "05_checkpoint_interval_sweep": sweep})

        if not args.skip_performance:
            log("Latency: upload, update, verify")
            latency = (perf.measure_upload(work, params["sizes"], params["latency_reps"])
                       + perf.measure_update(work, params["sizes"], params["latency_reps"])
                       + perf.measure_verify(work, params["sizes"], params["latency_reps"]))
            write_csv(out / "raw" / "latency.csv", latency)
            lat_table, overhead = latency_tables(latency)
            tables.update({"06_latency": lat_table, "07_overhead_vs_baseline": overhead})

            log("Verification vs. number of versions")
            versions = perf.measure_version_scaling(work, params["version_counts"], params["version_reps"])
            write_csv(out / "raw" / "version_scaling.csv", versions)
            tables["08_version_scaling"] = simple_table(versions, ["versions"], {"versions": "Versions"})

            log("Audit-history verification vs. log size")
            chain = perf.measure_chain_scaling(work, params["chain_records"], params["chain_reps"])
            write_csv(out / "raw" / "chain_scaling.csv", chain)
            tables["09_history_verification"] = simple_table(
                chain, ["records", "system"], {"records": "Audit records", "system": "Check"})

            log("Event recording overhead")
            append = perf.measure_append_overhead(work, params["append_reps"])
            write_csv(out / "raw" / "append_overhead.csv", append)
            tables["10_event_recording"] = simple_table(append, ["system"], {"system": "Configuration"})

            log("Text comparison time")
            diff = perf.measure_diff(work, params["diff_sizes"], params["diff_reps"])
            write_csv(out / "raw" / "diff.csv", diff)
            tables["11_text_comparison"] = simple_table(
                diff, ["size_bytes", "system"], {"size_bytes": "Size (bytes)", "system": "Case"})

            log("Storage overhead")
            storage = perf.measure_storage(work, params["storage_files"], params["storage_records"])
            write_csv(out / "raw" / "storage.csv", storage)
            tables["12_storage_overhead"] = [{"Metric": r["metric"], "System": r["system"],
                                              "Value": f"{r['value']:.1f}"} for r in storage]

            log("Memory")
            memory = perf.measure_memory(work, params["memory_big"], params["memory_records"])
            write_csv(out / "raw" / "memory.csv", memory)
            tables["13_peak_python_memory"] = [{"Operation": r["operation"],
                                                "Peak Python heap (KiB)": f"{r['peak_kib']:.1f}"}
                                               for r in memory]
    finally:
        remove_tree(work)

    for name, rows in tables.items():
        write_csv(out / "tables" / f"{name}.csv", rows)
        md.append(f"## {name.split('_', 1)[1].replace('_', ' ').capitalize()}\n\n{markdown_table(rows)}")

    log("Figures")
    made = plots.make_all(str(out / "raw"), str(out / "figures"), ATTACKS, list(VARIANTS),
                          {a: ATTACKS_BY_ID[a].title for a in INTERVAL_ATTACKS})
    elapsed = time.perf_counter() - started
    header = (f"# Experiment results\n\nGenerated by `python -m experiments.run_all"
              f"{' --quick' if profile == 'quick' else ''}` in {elapsed / 60:.1f} minutes. "
              "All values are measured; nothing is entered by hand.\n\n## Environment\n\n"
              + markdown_table([{"Key": k, "Value": v} for k, v in env_info.items()]))
    with open(out / "summary.md", "w", encoding="utf-8") as fh:
        fh.write(header + "\n" + "\n".join(md))
    log(f"Done in {elapsed / 60:.1f} min: {len(tables)} tables, {len(made)} figures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
