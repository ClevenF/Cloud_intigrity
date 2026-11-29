"""Figures for the experiment results (static PNGs for the paper and the web UI).

Every figure is drawn from the raw CSV samples written by run_all.py and has a
table twin in results/tables/. Visual conventions: a validated categorical
palette (slots in fixed order: blue, orange, aqua, yellow), 2 px lines, marker
shapes as a second encoding beside colour, solid hairline grid, a single
y-axis per panel, and legends for every multi-series panel.
"""
import csv
import os
import statistics

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.ticker import FuncFormatter, LogLocator, NullLocator  # noqa: E402

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]  # validated, fixed order
MARKERS = ["o", "s", "^", "D"]
SEQUENTIAL = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]

SYSTEM_STYLE = {"baseline": 0, "framework": 1, "hash_only": 2}
SYSTEM_LABEL = {"baseline": "Baseline (B0)", "framework": "Framework (V3)",
                "hash_only": "SHA-256 re-hash only"}


def _style():
    plt.rcParams.update({
        "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
        "font.family": ["Segoe UI", "DejaVu Sans", "sans-serif"], "font.size": 9,
        "text.color": INK, "axes.labelcolor": INK_2, "axes.edgecolor": AXIS,
        "axes.titlesize": 10, "axes.titleweight": "semibold", "axes.titlecolor": INK,
        "xtick.color": MUTED, "ytick.color": MUTED, "xtick.labelcolor": INK_2,
        "ytick.labelcolor": INK_2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
        "grid.linestyle": "-", "axes.spines.top": False, "axes.spines.right": False,
        "lines.linewidth": 2, "lines.markersize": 5.5, "legend.frameon": False,
        "legend.fontsize": 8, "axes.axisbelow": True,
    })


def _read(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _series(ax, x, y, slot, label, lo=None, hi=None):
    color = SERIES[slot]
    if lo is not None:
        ax.fill_between(x, lo, hi, color=color, alpha=0.14, linewidth=0)
    ax.plot(x, y, color=color, marker=MARKERS[slot], label=label,
            markeredgecolor=SURFACE, markeredgewidth=1.2)


def _quartiles(values):
    values = sorted(values)
    if len(values) < 4:
        return values[0], statistics.median(values), values[-1]
    q = statistics.quantiles(values, n=4)
    return q[0], q[1], q[2]


def _plain_log_y(ax):
    """Log-scale y axis with 1-2-5 ticks written as plain numbers."""
    ax.set_yscale("log")
    ax.yaxis.set_major_locator(LogLocator(base=10, subs=(1, 2, 5)))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))


def _size_label(n):
    n = int(n)
    if n >= 1024 * 1024:
        return f"{n // (1024 * 1024)} MiB"
    if n >= 1024:
        return f"{n // 1024} KiB"
    return f"{n} B"


def _save(fig, out_dir, name):
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, name), dpi=180)
    plt.close(fig)


def detection_matrix(raw_dir, out_dir, attacks, variants):
    rows = [r for r in _read(os.path.join(raw_dir, "detection.csv"))
            if r["workload"] == "text" and r["applicable"] == "True"]
    rate = {}
    for a in attacks:
        for v in variants:
            hits = [r["detected"] == "True" for r in rows if r["attack"] == a.id and r["variant"] == v]
            rate[(a.id, v)] = 100 * sum(hits) / len(hits) if hits else float("nan")
    fig, ax = plt.subplots(figsize=(6.6, 0.27 * len(attacks) + 1.2))
    cmap = LinearSegmentedColormap.from_list("seq", ["#f0efec"] + SEQUENTIAL)
    grid = [[rate[(a.id, v)] for v in variants] for a in attacks]
    ax.imshow(grid, cmap=cmap, vmin=0, vmax=100, aspect="auto")
    ax.grid(False)
    for i, a in enumerate(attacks):
        for j, v in enumerate(variants):
            value = rate[(a.id, v)]
            ax.text(j, i, "–" if value != value else f"{value:.0f}", ha="center", va="center",
                    fontsize=7.5, color="#ffffff" if value >= 60 else INK)  # NaN: prevented
    ax.set_xticks(range(len(variants)), [f"{v}" for v in variants])
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(attacks)), [f"[{a.capability}] {a.title}" for a in attacks], fontsize=7.5)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(length=0)
    ax.set_title("Detection rate (%) by attack and verification variant", pad=22)
    _save(fig, out_dir, "detection_matrix.png")


def operation_latency(raw_dir, out_dir):
    rows = _read(os.path.join(raw_dir, "latency.csv"))
    panels = [("upload", "Upload (new file)"),
              ("update", "Update (B0 overwrites, V3 adds a version)"),
              ("verify", "Verify one version (result recorded)")]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.7))
    for ax, (experiment, title) in zip(axes, panels):
        subset = [r for r in rows if r["experiment"] == experiment]
        all_sizes = sorted({int(r["size_bytes"]) for r in subset})
        for system in ("baseline", "framework", "hash_only"):
            sizes = sorted({int(r["size_bytes"]) for r in subset if r["system"] == system})
            if not sizes:
                continue
            stats = [_quartiles([float(r["ms"]) for r in subset
                                 if r["system"] == system and int(r["size_bytes"]) == s]) for s in sizes]
            _series(ax, sizes, [m for _, m, _ in stats], SYSTEM_STYLE[system], SYSTEM_LABEL[system],
                    [lo for lo, _, _ in stats], [hi for _, _, hi in stats])
        ax.set_xscale("log", base=2)
        _plain_log_y(ax)
        ax.set_xticks(all_sizes, [_size_label(s) for s in all_sizes], rotation=30)
        ax.xaxis.set_minor_locator(NullLocator())
        ax.set_xlabel("File size")
        ax.set_ylabel("Median time (ms)")
        ax.set_title(title, fontsize=9)
    handles, labels = axes[2].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.0))
    fig.text(0.5, 0.005, "Lines: median; shaded band: interquartile range. Log scales.",
             ha="center", fontsize=7.5, color=MUTED)
    fig.tight_layout(rect=(0, 0.03, 1, 0.92))
    fig.savefig(os.path.join(out_dir, "operation_latency.png"), dpi=180)
    plt.close(fig)


def version_scaling(raw_dir, out_dir):
    rows = _read(os.path.join(raw_dir, "version_scaling.csv"))
    counts = sorted({int(r["versions"]) for r in rows})
    stats = [_quartiles([float(r["ms"]) for r in rows if int(r["versions"]) == k]) for k in counts]
    fig, ax = plt.subplots(figsize=(5.2, 3.3))
    _series(ax, counts, [m for _, m, _ in stats], 1, "Framework (V3)",
            [lo for lo, _, _ in stats], [hi for _, _, hi in stats])
    ax.set_xlabel("Stored versions of the file (64 KiB each)")
    ax.set_ylabel("Median time to verify all versions (ms)")
    ax.set_title("Verification time vs. number of stored versions")
    ax.set_ylim(bottom=0)
    _save(fig, out_dir, "version_scaling.png")


def chain_scaling(raw_dir, out_dir):
    rows = _read(os.path.join(raw_dir, "chain_scaling.csv"))
    names = [("hash_chain_only", "Hash chain only (V1)"), ("hash_chain_hmac", "Hash chain + HMAC (V2)"),
             ("checkpoints", "Checkpoint verification"), ("full_history_check", "Full history check (V3)")]
    fig, ax = plt.subplots(figsize=(5.6, 3.5))
    for slot, (name, label) in enumerate(names):
        counts = sorted({int(r["records"]) for r in rows if r["system"] == name})
        stats = [_quartiles([float(r["ms"]) for r in rows
                             if r["system"] == name and int(r["records"]) == n]) for n in counts]
        _series(ax, counts, [m for _, m, _ in stats], slot, label,
                [lo for lo, _, _ in stats], [hi for _, _, hi in stats])
    ax.set_xscale("log")
    _plain_log_y(ax)
    ax.set_xlabel("Audit records (one checkpoint per 10 records)")
    ax.set_ylabel("Median time (ms)")
    ax.set_title("Audit-history verification time vs. log size")
    ax.legend(loc="upper left", fontsize=7.5)
    _save(fig, out_dir, "chain_scaling.png")


def append_overhead(raw_dir, out_dir):
    rows = _read(os.path.join(raw_dir, "append_overhead.csv"))
    order = [("baseline_row", "Baseline: verification row"),
             ("audit_no_checkpoint", "Audit record, no checkpoint"),
             ("audit_cp_interval_100", "Audit record, checkpoint every 100"),
             ("audit_cp_interval_10", "Audit record, checkpoint every 10"),
             ("audit_cp_interval_1", "Audit record, checkpoint every write")]
    medians = [statistics.median([float(r["ms"]) for r in rows if r["system"] == name])
               for name, _ in order]
    fig, ax = plt.subplots(figsize=(6.2, 2.8))
    y = range(len(order))
    ax.barh(y, medians, color=SERIES[0], height=0.55)
    for i, m in zip(y, medians):
        ax.text(m, i, f"  {m:.2f} ms", va="center", fontsize=8, color=INK_2)
    ax.set_yticks(list(y), [label for _, label in order])
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Median time per recorded event (ms, one transaction each)")
    ax.set_title("Cost of recording one event")
    ax.set_xlim(0, max(medians) * 1.3)
    _save(fig, out_dir, "append_overhead.png")


def interval_sweep(raw_dir, out_dir, titles):
    rows = _read(os.path.join(raw_dir, "interval_sweep.csv"))
    attacks = list(dict.fromkeys(r["attack"] for r in rows))
    fig, ax = plt.subplots(figsize=(5.8, 3.5))
    for slot, attack in enumerate(attacks):
        intervals = sorted({int(r["interval"]) for r in rows if r["attack"] == attack})
        rates = []
        for i in intervals:
            hits = [r["detected"] == "True" for r in rows
                    if r["attack"] == attack and int(r["interval"]) == i and r["applicable"] == "True"]
            rates.append(100 * sum(hits) / len(hits) if hits else float("nan"))
        _series(ax, intervals, rates, slot, titles.get(attack, attack))
    ax.set_xscale("log")
    ax.set_xticks(intervals, [str(i) for i in intervals])
    ax.minorticks_off()
    ax.set_ylim(-3, 103)
    ax.set_xlabel("Checkpoint interval (audit records per checkpoint)")
    ax.set_ylabel("Detection rate by V3 (%)")
    ax.set_title("Effect of checkpoint interval on detection")
    ax.legend(loc="lower left")
    _save(fig, out_dir, "interval_sweep.png")


def diff_time(raw_dir, out_dir):
    rows = _read(os.path.join(raw_dir, "diff.csv"))
    fig, ax = plt.subplots(figsize=(5.2, 3.3))
    for slot, (case, label) in enumerate([("1pct_lines_changed", "1% of lines changed"),
                                          ("all_lines_changed", "Every line changed")]):
        sizes = sorted({int(r["size_bytes"]) for r in rows if r["system"] == case})
        stats = [_quartiles([float(r["ms"]) for r in rows
                             if r["system"] == case and int(r["size_bytes"]) == s]) for s in sizes]
        _series(ax, sizes, [m for _, m, _ in stats], slot, label,
                [lo for lo, _, _ in stats], [hi for _, _, hi in stats])
    ax.set_xscale("log", base=2)
    ax.set_xticks(sizes, [_size_label(s) for s in sizes])
    ax.minorticks_off()
    ax.set_xlabel("Text file size")
    ax.set_ylabel("Median comparison time (ms)")
    ax.set_title("Line- and word-level comparison time")
    ax.set_ylim(bottom=0)
    ax.legend(loc="upper left")
    _save(fig, out_dir, "diff_time.png")


def make_all(raw_dir, out_dir, attacks, variants, interval_titles):
    _style()
    os.makedirs(out_dir, exist_ok=True)
    made = []
    jobs = [
        ("detection.csv", lambda: detection_matrix(raw_dir, out_dir, attacks, variants)),
        ("latency.csv", lambda: operation_latency(raw_dir, out_dir)),
        ("version_scaling.csv", lambda: version_scaling(raw_dir, out_dir)),
        ("chain_scaling.csv", lambda: chain_scaling(raw_dir, out_dir)),
        ("append_overhead.csv", lambda: append_overhead(raw_dir, out_dir)),
        ("interval_sweep.csv", lambda: interval_sweep(raw_dir, out_dir, interval_titles)),
        ("diff.csv", lambda: diff_time(raw_dir, out_dir)),
    ]
    for source, job in jobs:
        if os.path.exists(os.path.join(raw_dir, source)):
            job()
            made.append(source)
    return made
