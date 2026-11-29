# Experimental methodology

How to reproduce: `python -m experiments.run_all` (full) or
`python -m experiments.run_all --quick`. Results are written to
`experiments/results/` and shown on the web UI's **Experiment results** page.
The measured numbers are in [`experiments/results/summary.md`](../experiments/results/summary.md).

## Systems compared

| Name | What it is |
|---|---|
| **B0 baseline** | Hash-only integrity checking, as in Phase 1 and Tripwire-style checkers [16]. For detection, it is the framework's file layer alone. For performance, it is a **standalone** system (`experiments/baseline.py`) using the same object store and hashing code, one SQLite table of reference digests, no versions, no audit log, no checkpoints. Updates overwrite. |
| **V1** | B0 + metadata cross-check against the audit log + hash-chain verification, **ignoring** HMAC tags |
| **V2** | V1 + HMAC tag verification |
| **V3 framework** | V2 + independent checkpoint verification (full system) |

V1 to V3 share one implementation (`app/checks.py`). Layers are switched
on and off with flags, so differences between variants come only from the
mechanisms under test.

## Detection experiments

**Workload** (`experiments/env.py`). Each trial builds a fresh system in an
empty directory. It has 4 files with 3 versions each (text: 40 random-word
lines; binary: 2,000 random bytes). Each file has a 50 % chance of a restore
of v1 and a 50 % chance of an authorised deletion of v1, followed by
verification of every file. The workload is seeded, so trial *t* always
produces the same system.

**Attacks** (`experiments/attacks.py`). 24 attacks across capability levels
A1–A5 and C (threat model Section 3). Each attack chooses its target with a
PRNG seeded by `(attack, trial)` and works directly on the database file,
object store and checkpoint file.

**Measurement.** After an attack, every variant runs `run_system_check`
with `record=False`, so checking never modifies the system. The attack counts
as detected if the variant reports at least one finding. Trials where the
attack has no valid target are counted as "not applicable" and excluded.
Every variant also checks 2 × *n* clean systems (text and binary). Any
finding on a clean system is a false positive.

**Checkpoint-interval sweep.** Four attacks that only checkpoints can catch
(truncation, rollback, digest substitution and record erasure with a stolen
audit key) are run under V3 with checkpoint intervals of 1–50 records.

| Parameter | Full | Quick |
|---|---|---|
| Trials per attack and workload | 30 | 5 |
| Clean trials per workload | 30 | 5 |
| Interval sweep | 1, 2, 5, 10, 20, 50 × 30 trials | 1, 5, 20, 50 × 8 trials |

## Performance experiments

| Experiment | What is timed | Variable |
|---|---|---|
| Upload | `create_file` (V3) vs. `BaselineSystem.upload` | file size 1 KiB–32 MiB |
| Update | `add_version` (V3, keeps history) vs. overwrite (B0) | file size |
| Verify | one version, result recorded (V3: verification row + audit record + checkpoint; B0: verification row); also bare re-hash | file size |
| Version scaling | verifying a 64 KiB file with *k* stored versions | *k* = 1–50 |
| History verification | hash chain only, chain + HMAC, checkpoints, full history check | 100–50,000 records (1 checkpoint / 10 records) |
| Event recording | one recorded event per transaction, by checkpoint policy | none / every 100 / 10 / 1 |
| Text comparison | `compare_bytes` with 1 % of lines changed and with every line changed | 16–448 KiB (both versions must stay under the 512 KiB diff limit; the harness refuses to time the fallback) |
| Storage | metadata bytes per file, bytes per audit record and per checkpoint, version storage ratio | — |
| Memory | peak Python heap (tracemalloc) for upload, verify, chain check, diff | — |

**Timing method.** Wall-clock time with `time.perf_counter_ns` around the
operation only. Two warm-up runs per configuration are discarded (one for the
longer history checks). Each configuration runs in a fresh directory.
Content comes from a seeded PRNG. The tables report n, median, mean,
standard deviation and p95. The figures show medians with interquartile
bands.

**Fairness controls.** Both systems use the same object store, the same
`verify_object` routine and the same SQLite settings (rollback journal,
`synchronous=FULL`, the Python default).

## Threats to validity

- **Single machine, one run.** Absolute timings depend on the disk,
  antivirus scanning, OS caches and background load. The environment is
  recorded in `environment.json`. Compare relative differences, not
  absolute numbers, across machines.
- **Warm OS cache.** Files are verified shortly after being written, so
  reads mostly hit the page cache in both systems. Cold-cache verification
  of large files would be slower for both.
- **Local storage only.** No network or cloud latency is included. In a
  real cloud deployment, network transfer would dominate verification time.
- **Synthetic workload and attacks.** Detection rates are rates over our
  simulated attacks, not estimates of real-world attack frequency. An
  attack outside the catalogue could behave differently.
- **Small systems in detection trials** (about 12 versions, 30–60 audit
  records). Detection logic does not depend on size, but the interval
  sweep's rates depend on the ratio of interval to log length.
- **tracemalloc** measures Python-heap allocations only, not C-level buffers
  or the process's total memory.
- **Same author for system and attacks.** The attack suite may share blind
  spots with the design. Independent red-teaming would strengthen the
  results.
