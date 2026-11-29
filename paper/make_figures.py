"""Draw the paper's figures at IEEE column width (vector PDF) from the raw experiment data.

Usage (project root, after `python -m experiments.run_all`):

    python paper/make_figures.py

Writes paper/ieee/figures/architecture.pdf (a compact version of
docs/figures/architecture.png for a full-width figure), interval_sweep.pdf
and chain_scaling.pdf.
The web UI keeps using the PNGs in experiments/results/figures/; these are
the same data drawn for a 3.5-inch column with print-sized text.
"""
import csv
import os
import statistics

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402
from matplotlib.ticker import FuncFormatter, LogLocator, NullLocator  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "experiments", "results", "raw")
OUT = os.path.join(ROOT, "paper", "ieee", "figures")

INK, INK_2, GRID, AXIS = "#0b0b0b", "#52514e", "#e1e0d9", "#9a998f"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]  # validated categorical order
MARKERS = ["o", "s", "^", "D"]
DASHES = ["-", "--", "-.", ":"]  # second and third encodings for grayscale print
COLUMN = 3.5  # inches, IEEE two-column

INTERVAL_TITLES = {
    "truncate_tail": "Truncate log tail",
    "rollback_snapshot": "Roll back DB + storage",
    "substitute_with_audit_key": "Substitute digest, stolen $K_{audit}$",
    "erase_event_with_audit_key": "Erase record, stolen $K_{audit}$",
}
CHAIN_SERIES = [
    ("hash_chain_only", "Hash chain (V1)"),
    ("hash_chain_hmac", "Chain + HMAC (V2)"),
    ("checkpoints", "Checkpoints only"),
    ("full_history_check", "Full history check (V3)"),
]


def style():
    plt.rcParams.update({
        "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "mathtext.fontset": "stix", "font.size": 8, "axes.labelsize": 8,
        "xtick.labelsize": 7.5, "ytick.labelsize": 7.5, "legend.fontsize": 7,
        "axes.edgecolor": AXIS, "axes.labelcolor": INK, "text.color": INK,
        "xtick.color": AXIS, "ytick.color": AXIS, "xtick.labelcolor": INK_2,
        "ytick.labelcolor": INK_2, "axes.grid": True, "grid.color": GRID,
        "grid.linewidth": 0.5, "axes.axisbelow": True, "axes.spines.top": False,
        "axes.spines.right": False, "lines.linewidth": 1.4, "lines.markersize": 4.5,
        "legend.frameon": False, "pdf.fonttype": 42,
    })


def read(name):
    with open(os.path.join(RAW, name), newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def plot_series(ax, x, y, slot, label):
    ax.plot(x, y, color=SERIES[slot], marker=MARKERS[slot], linestyle=DASHES[slot],
            label=label, markeredgecolor="white", markeredgewidth=0.6)


def interval_sweep():
    rows = read("interval_sweep.csv")
    fig, ax = plt.subplots(figsize=(COLUMN, 2.15))
    for slot, attack in enumerate(dict.fromkeys(r["attack"] for r in rows)):
        intervals = sorted({int(r["interval"]) for r in rows if r["attack"] == attack})
        rates = []
        for i in intervals:
            hits = [r["detected"] == "True" for r in rows if r["attack"] == attack
                    and int(r["interval"]) == i and r["applicable"] == "True"]
            rates.append(100 * sum(hits) / len(hits))
        plot_series(ax, intervals, rates, slot, INTERVAL_TITLES.get(attack, attack))
    ax.set_xscale("log")
    ax.set_xticks(intervals, [str(i) for i in intervals])
    ax.minorticks_off()
    ax.set_ylim(-4, 104)
    ax.set_xlabel("Checkpoint interval $I$ (audit records per checkpoint)")
    ax.set_ylabel("V3 detection rate (%)")
    ax.legend(loc="lower left", handlelength=2.6)
    save(fig, "interval_sweep.pdf")


def chain_scaling():
    rows = read("chain_scaling.csv")
    fig, ax = plt.subplots(figsize=(COLUMN, 2.15))
    for slot, (name, label) in enumerate(CHAIN_SERIES):
        counts = sorted({int(r["records"]) for r in rows if r["system"] == name})
        medians = [statistics.median(float(r["ms"]) for r in rows
                                     if r["system"] == name and int(r["records"]) == n)
                   for n in counts]
        plot_series(ax, counts, medians, slot, label)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.yaxis.set_major_locator(LogLocator(base=10))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_xlabel("Audit records (one checkpoint per 10 records)")
    ax.set_ylabel("Median verification time (ms)")
    ax.legend(loc="upper left", handlelength=2.6)
    save(fig, "chain_scaling.pdf")


def save(fig, name, tight=True):
    """Write the PDF used by LaTeX and a PNG twin used by paper.md's preview."""
    if tight:
        fig.tight_layout(pad=0.3)
    path = os.path.join(OUT, name)
    fig.savefig(path)
    fig.savefig(path[:-4] + ".png", dpi=200, facecolor="white")
    plt.close(fig)
    print(f"wrote {path} (+ .png)")


BLUE, BLUE_BG = "#2a78d6", "#e6f0fc"
ORANGE, ORANGE_BG = "#c9541f", "#fdebe3"
AQUA, AQUA_BG = "#13875e", "#e3f6ee"
LINE = "#898781"


def _box(ax, x, y, w, h, title, lines=(), edge=LINE, face="white"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.05",
                                linewidth=0.8, edgecolor=edge, facecolor=face))
    ax.text(x + w / 2, y + h - 0.07, title, ha="center", va="top", fontsize=7,
            fontweight="bold", color=INK)
    for i, line in enumerate(lines):
        ax.text(x + w / 2, y + h - 0.24 - i * 0.13, line, ha="center", va="top",
                fontsize=6.3, color=INK_2)


def _region(ax, x, y, w, h, label, edge, face):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.07",
                                linewidth=0.8, edgecolor=edge, facecolor=face))
    ax.text(x + 0.07, y + 0.04, label, ha="left", va="bottom", fontsize=6.5,
            fontweight="bold", color=edge)


def _arrow(ax, x0, y0, x1, y1, color=LINE):
    ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle="-|>", mutation_scale=7,
                                 linewidth=0.8, color=color, shrinkA=0, shrinkB=0))


def architecture():
    """Compact architecture diagram for a full-width (7.16 in) IEEE figure."""
    width, height = 7.16, 2.5
    fig = plt.figure(figsize=(width, height))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, width)
    ax.set_ylim(0, height)
    ax.axis("off")
    ax.grid(False)

    _box(ax, 0.05, 2.08, width - 0.1, 0.37, "Client operations",
         ["upload  ·  update  ·  restore version  ·  authorised delete  ·  verify  ·  system check"],
         edge=BLUE, face=BLUE_BG)
    services = [
        ("File integrity", ["SHA-256 re-hash per version", "INTACT / MODIFIED / MISSING"]),
        ("Versioning", ["append-only versions", "digest-checked restore"]),
        ("Change detection", ["line + word diff of", "verified UTF-8 text"]),
        ("Audit log", ["canonical records, hash chain,", "HMAC-SHA-256 with $K_{audit}$"]),
        ("Checkpoints", ["authenticated log head", "with $K_{cp}$ every $I$ records"]),
    ]
    w, gap, x = 1.35, 0.0875, 0.05
    for title, lines in services:
        _box(ax, x, 1.3, w, 0.6, title, lines)
        x += w + gap
    _box(ax, 0.05, 0.98, width - 0.1, 0.22,
         "Layered system check:  file  |  metadata  |  audit log  |  checkpoints  (reported separately)")
    for xc in (0.73, 2.17, 3.6):
        _arrow(ax, xc, 2.08, xc, 1.9)
    _arrow(ax, 5.05, 2.08, 5.05, 1.9)
    _arrow(ax, 6.48, 2.08, 6.48, 1.9)

    _region(ax, 0.05, 0.05, 4.5, 0.83, "Untrusted storage (attackers A1–A3 may write)", ORANGE, ORANGE_BG)
    _region(ax, 4.65, 0.05, width - 4.7, 0.83, "Independent trust anchor (assumed out of reach)",
            AQUA, AQUA_BG)
    _box(ax, 0.15, 0.21, 1.9, 0.52, "Object store", ["one immutable object per version", "random 128-bit object IDs"])
    _box(ax, 2.2, 0.21, 2.25, 0.52, "Metadata database", ["files, versions, reference digests,", "audit log (same transaction)"])
    _box(ax, 4.75, 0.21, 1.0, 0.52, "Keys", ["$K_{audit}$, $K_{cp}$", "outside the DB"])
    _box(ax, 5.85, 0.21, 1.21, 0.52, "Checkpoint store", ["append-only,", "WORM in deployment"])
    for xc in (1.1, 3.32):
        _arrow(ax, xc, 0.98, xc, 0.73)
    _arrow(ax, 6.45, 0.98, 6.45, 0.73, AQUA)
    _arrow(ax, 5.25, 0.73, 5.25, 0.98, AQUA)
    save(fig, "architecture.pdf", tight=False)


def main():
    os.makedirs(OUT, exist_ok=True)
    style()
    interval_sweep()
    chain_scaling()
    architecture()


if __name__ == "__main__":
    main()
