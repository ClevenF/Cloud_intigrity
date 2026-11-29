"""Statistics for the detection results (journal item J7).

Reads experiments/results/raw/detection.csv and writes, to
experiments/results/statistics/:

* detection_ci.csv  - every detection rate (per variant: overall, per
  capability, per attack target, per attack) with a Wilson 95% interval;
* false_positive_ci.csv - false-positive rates with Wilson 95% intervals
  (for 0/n the upper bound is the one-sided bound to quote);
* paired_comparisons.csv - exact McNemar tests between variants. Every
  variant checks the same attacked system in a trial, so the outcomes are
  paired; the test uses only the discordant trials (b: caught by A only,
  c: caught by B only), with an exact two-sided binomial p-value.

Usage: python -m experiments.stat_analysis [--results DIR]
"""
import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path

from experiments.run_all import attack_target

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RESULTS = ROOT / "experiments" / "results"
Z95 = 1.959963984540054
VARIANT_ORDER = ("B0", "V1", "V2", "V3", "BA", "V3A")
PAIRS = (("V1", "B0"), ("V2", "V1"), ("V3", "V2"), ("V3", "B0"), ("BA", "B0"),
         ("V3", "BA"), ("V3A", "V3"), ("V3A", "BA"))


def wilson(hits, n, z=Z95):
    """Wilson score interval for a binomial proportion, as (low, high)."""
    if n == 0:
        return float("nan"), float("nan")
    p = hits / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    low = 0.0 if hits == 0 else max(0.0, centre - half)
    high = 1.0 if hits == n else min(1.0, centre + half)
    return low, high


def mcnemar_exact(b, c):
    """Two-sided exact McNemar p-value: binomial test of b vs. c at p = 0.5."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def load(results):
    rows = list(csv.DictReader(open(results / "raw" / "detection.csv", encoding="utf-8")))
    return [r for r in rows if r["applicable"] == "True"]


def ci_row(variant, scope, group, hits, n):
    low, high = wilson(hits, n)
    return {"Variant": variant, "Scope": scope, "Group": group, "Detected": hits, "Trials": n,
            "Rate (%)": f"{100 * hits / n:.1f}", "Wilson 95% low (%)": f"{100 * low:.1f}",
            "Wilson 95% high (%)": f"{100 * high:.1f}"}


def detection_ci(rows):
    attacked = [r for r in rows if r["attack"] != "none"]
    groupings = (("all attacks", lambda r: "all"),
                 ("capability", lambda r: r["capability"]),
                 ("target", attack_target),
                 ("attack", lambda r: f"{r['attack']} ({r['workload']})"))
    out = []
    for scope, key in groupings:
        for variant in VARIANT_ORDER:
            counts = defaultdict(lambda: [0, 0])
            for r in attacked:
                if r["variant"] == variant:
                    c = counts[key(r)]
                    c[0] += r["detected"] == "True"
                    c[1] += 1
            for group in sorted(counts) if scope != "attack" else counts:
                out.append(ci_row(variant, scope, group, *counts[group]))
    return out


def false_positive_ci(rows):
    out = []
    clean = [r for r in rows if r["attack"] == "none"]
    for variant in VARIANT_ORDER:
        vs = [r for r in clean if r["variant"] == variant]
        hits = sum(r["detected"] == "True" for r in vs)
        out.append(ci_row(variant, "clean systems", "all workloads", hits, len(vs)))
    return out


def paired_comparisons(rows):
    attacked = [r for r in rows if r["attack"] != "none"]
    outcome = {(r["attack"], r["workload"], r["seed"], r["variant"]): r["detected"] == "True"
               for r in attacked}
    trials = sorted({k[:3] for k in outcome})
    out = []
    for a, b in PAIRS:
        both = [t for t in trials if t + (a,) in outcome and t + (b,) in outcome]
        only_a = sum(outcome[t + (a,)] and not outcome[t + (b,)] for t in both)
        only_b = sum(outcome[t + (b,)] and not outcome[t + (a,)] for t in both)
        p = mcnemar_exact(only_a, only_b)
        out.append({"A": a, "B": b, "Paired trials": len(both),
                    "Detected by A only": only_a, "Detected by B only": only_b,
                    "Exact McNemar p": f"{p:.3g}" if p >= 1e-300 else "<1e-300"})
    return out


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def markdown(rows):
    header = list(rows[0])
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(r[h]) for h in header) + " |" for r in rows]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Confidence intervals and paired tests.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    args = parser.parse_args(argv)
    rows = load(args.results)
    out = args.results / "statistics"
    out.mkdir(exist_ok=True)
    tables = {"detection_ci": detection_ci(rows), "false_positive_ci": false_positive_ci(rows),
              "paired_comparisons": paired_comparisons(rows)}
    for name, table in tables.items():
        write_csv(out / f"{name}.csv", table)
    summary_ci = [r for r in tables["detection_ci"] if r["Scope"] != "attack"]
    (out / "summary.md").write_text(
        "# Detection statistics\n\nGenerated by `python -m experiments.stat_analysis` from "
        "`raw/detection.csv`. Intervals are Wilson 95% score intervals; paired tests are "
        "exact two-sided McNemar tests on the same attacked systems. Per-attack intervals "
        "are in `detection_ci.csv`.\n\n## Detection rates\n\n" + markdown(summary_ci)
        + "\n## False positives\n\n" + markdown(tables["false_positive_ci"])
        + "\n## Paired comparisons\n\n" + markdown(tables["paired_comparisons"]),
        encoding="utf-8")
    print(f"wrote {len(tables)} tables to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
