"""Draw docs/figures/architecture.png (the system architecture diagram).

Usage: python scripts/make_architecture_diagram.py
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "figures", "architecture.png")

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
LINE = "#898781"
BLUE, BLUE_BG = "#2a78d6", "#e6f0fc"
ORANGE, ORANGE_BG = "#eb6834", "#fdebe3"
AQUA, AQUA_BG = "#1baf7a", "#e3f6ee"
GRAY_BG = "#f0efec"


def box(ax, x, y, w, h, title, lines=(), edge=LINE, face="#ffffff", title_size=9.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                linewidth=1.2, edgecolor=edge, facecolor=face))
    ax.text(x + w / 2, y + h - 0.2, title, ha="center", va="top", fontsize=title_size,
            fontweight="semibold", color=INK)
    for i, line in enumerate(lines):
        ax.text(x + w / 2, y + h - 0.52 - i * 0.27, line, ha="center", va="top", fontsize=7.6,
                color=INK_2)


def region(ax, x, y, w, h, label, face, edge, label_at_bottom=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                                linewidth=1.0, edgecolor=edge, facecolor=face))
    if label_at_bottom:
        ax.text(x + 0.15, y + 0.08, label, ha="left", va="bottom", fontsize=8, color=edge,
                fontweight="semibold")
    else:
        ax.text(x + 0.15, y + h - 0.1, label, ha="left", va="top", fontsize=8, color=edge,
                fontweight="semibold")


def arrow(ax, start, end, label=None, color=LINE, offset=(0, 0)):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=10,
                                 linewidth=1.1, color=color, shrinkA=2, shrinkB=2))
    if label:
        mx, my = (start[0] + end[0]) / 2 + offset[0], (start[1] + end[1]) / 2 + offset[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=7, color=INK_2,
                bbox={"boxstyle": "round,pad=0.15", "facecolor": SURFACE, "edgecolor": "none"})


def main():
    fig, ax = plt.subplots(figsize=(11, 6.6))
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.6)
    ax.axis("off")
    plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans", "sans-serif"]

    # Entry points
    box(ax, 0.3, 5.45, 3.2, 1.0, "Web interface (Flask)",
        ["routes.py, templates/, security.py (CSRF)"], edge=BLUE, face=BLUE_BG)
    box(ax, 3.9, 5.45, 3.2, 1.0, "Command line",
        ["flask check | checkpoint | init-db", "audit-import-legacy (cli.py)"], edge=BLUE, face=BLUE_BG)
    box(ax, 7.5, 5.45, 3.2, 1.0, "Experiment harness",
        ["experiments/: workloads, 24 attacks,", "detection + performance, plots"], edge=BLUE, face=BLUE_BG)

    # Services
    region(ax, 0.3, 2.6, 10.4, 2.6, "Framework services (no Flask dependency)", "#ffffff", LINE)
    services = [
        (0.5, "Version management", ["versioning.py", "append-only versions,", "verified restore"]),
        (2.55, "Change detection", ["diffing.py", "line + word diff", "(UTF-8 text only)"]),
        (4.6, "File integrity", ["integrity.py, storage.py", "SHA-256 re-hash,", "generated object IDs"]),
        (6.65, "Audit log", ["audit.py", "canonical JSON, hash", "chain, HMAC-SHA-256"]),
        (8.7, "Checkpoints", ["checkpoints.py", "signed head records,", "separate key + store"]),
    ]
    for x, title, lines in services:
        box(ax, x, 3.45, 1.85, 1.4, title, lines, title_size=8.6)
    box(ax, 0.5, 2.75, 10.0, 0.52, "System integrity check (checks.py): file, metadata, audit-log and "
        "checkpoint layers, reported separately", title_size=8.2)

    # Storage
    region(ax, 0.3, 0.15, 6.35, 2.0, "Untrusted storage (attacker levels A1-A3 may write)",
           ORANGE_BG, ORANGE, label_at_bottom=True)
    region(ax, 6.85, 0.15, 3.85, 2.0, "Independent trust anchor (out of reach)",
           AQUA_BG, AQUA, label_at_bottom=True)
    box(ax, 0.5, 0.55, 2.6, 1.45, "Object store", ["instance/storage/<object-id>",
                                                   "one object per version", "(simulated cloud bucket)"])
    box(ax, 3.3, 0.55, 3.15, 1.45, "SQLite database", ["files, versions (reference digests)",
                                                       "verifications", "audit_log (chained, tagged)"])
    box(ax, 7.05, 0.55, 1.65, 1.45, "Keys", ["audit HMAC key", "checkpoint key", "(env or key files)"])
    box(ax, 8.85, 0.55, 1.65, 1.45, "Checkpoints", ["append-only", "JSON lines file", "(WORM in deployment)"])

    # Flows: short vertical arrows between layers, labelled beside the shaft
    for x in (1.9, 5.5, 9.1):
        arrow(ax, (x, 5.45), (x, 5.2))
    flows = [(1.8, "objects"), (4.875, "rows + audit records\n(one transaction)"),
             (9.675, "head checkpoints")]
    for x, label in flows:
        arrow(ax, (x, 2.6), (x, 2.0))
        ax.text(x + 0.08, 2.3, label, ha="left", va="center", fontsize=7, color=INK_2)
    arrow(ax, (7.875, 2.0), (7.875, 2.6), color=AQUA)
    ax.text(7.955, 2.3, "keys loaded\nat start", ha="left", va="center", fontsize=7, color=INK_2)

    fig.tight_layout()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fig.savefig(OUT, dpi=180, facecolor=SURFACE)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
