"""Draw the workflow charts for the base paper and for our framework.

Writes docs/figures/workflow_base_paper.png and docs/figures/workflow_ours.png.
The base-paper chart follows Algorithms 1-7 and the Results section of
Ahmed, Zubair & Tawfik, Sci. Rep. 16:16697 (2026).

Usage: python scripts/make_workflow_diagrams.py
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Polygon  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "docs", "figures")

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
LINE = "#898781"
KINDS = {
    "process": ("#2a78d6", "#e6f0fc"),
    "untrusted": ("#eb6834", "#fdebe3"),
    "anchor": ("#1baf7a", "#e3f6ee"),
}
OK = ("#1a8f5f", "#e3f6ee")
BAD = ("#c8372d", "#fbe6e4")
NEUTRAL = ("#6b6a66", "#f0efec")

STEP_H = 0.92
GAP = 0.3


def setup(title, subtitle, height):
    plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans", "sans-serif"]
    fig, ax = plt.subplots(figsize=(12, height))
    fig.patch.set_facecolor(SURFACE)
    fig.subplots_adjust(left=0, right=1, top=1, bottom=0)
    ax.set_facecolor(SURFACE)
    ax.set_xlim(0, 12)
    ax.set_ylim(0, height)
    ax.axis("off")
    ax.text(0.4, height - 0.3, title, ha="left", va="top", fontsize=15, fontweight="semibold",
            color=INK)
    ax.text(0.4, height - 0.72, subtitle, ha="left", va="top", fontsize=9, color=INK_2)
    return fig, ax


def lane_title(ax, x, y, text):
    ax.text(x, y, text, ha="left", va="top", fontsize=11, fontweight="semibold", color=INK)


def step(ax, x, top, w, num, title, lines, kind, where):
    edge, face = KINDS[kind]
    y = top - STEP_H
    ax.add_patch(FancyBboxPatch((x, y), w, STEP_H, boxstyle="round,pad=0.02,rounding_size=0.08",
                                linewidth=1.2, edgecolor=edge, facecolor=face))
    ax.add_patch(Circle((x + 0.3, top - 0.27), 0.17, facecolor=edge, edgecolor="none"))
    ax.text(x + 0.3, top - 0.27, str(num), ha="center", va="center", fontsize=8.5,
            fontweight="bold", color="#ffffff")
    ax.text(x + 0.58, top - 0.27, title, ha="left", va="center", fontsize=9.5,
            fontweight="semibold", color=INK)
    ax.text(x + w - 0.12, top - 0.27, where, ha="right", va="center", fontsize=7.4,
            fontweight="semibold", color=edge)
    for i, line in enumerate(lines):
        ax.text(x + 0.58, top - 0.55 - i * 0.22, line, ha="left", va="center", fontsize=7.7,
                color=INK_2)
    return y


def down(ax, x, y_from, y_to, label=None, color=LINE):
    ax.add_patch(FancyArrowPatch((x, y_from), (x, y_to), arrowstyle="-|>", mutation_scale=10,
                                 linewidth=1.1, color=color, shrinkA=1, shrinkB=1))
    if label:
        ax.text(x + 0.08, (y_from + y_to) / 2, label, ha="left", va="center", fontsize=7.2,
                color=INK_2)


def chain(ax, x, top, w, steps):
    """Draw steps top to bottom with arrows between them; return the bottom y."""
    y = top
    for i, s in enumerate(steps):
        if i:
            down(ax, x + w / 2, y, y - GAP)
            y -= GAP
        y = step(ax, x, y, w, *s)
    return y


def diamond(ax, cx, top, w, h, text):
    pts = [(cx, top), (cx + w / 2, top - h / 2), (cx, top - h), (cx - w / 2, top - h / 2)]
    ax.add_patch(Polygon(pts, closed=True, facecolor="#ffffff", edgecolor=INK_2, linewidth=1.2))
    ax.text(cx, top - h / 2, text, ha="center", va="center", fontsize=8.6, fontweight="semibold",
            color=INK)
    return top - h


def outcome(ax, cx, top, w, title, note, colors):
    edge, face = colors
    h = 0.62
    ax.add_patch(FancyBboxPatch((cx - w / 2, top - h), w, h,
                                boxstyle="round,pad=0.02,rounding_size=0.08",
                                linewidth=1.3, edgecolor=edge, facecolor=face))
    ax.text(cx, top - 0.2, title, ha="center", va="center", fontsize=9, fontweight="bold",
            color=edge)
    ax.text(cx, top - 0.44, note, ha="center", va="center", fontsize=7.2, color=INK_2)
    return top - h


def branch(ax, start, end, label):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=10, linewidth=1.1,
                                 color=LINE, shrinkA=1, shrinkB=1,
                                 connectionstyle="angle,angleA=0,angleB=90,rad=0"))
    ax.text((start[0] + end[0]) / 2, start[1] + 0.12, label, ha="center", va="bottom",
            fontsize=7.2, color=INK_2)


def note(ax, x, y, w, h, lines, title=None):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                linewidth=1.0, edgecolor=LINE, facecolor=NEUTRAL[1],
                                linestyle=(0, (3, 2))))
    ty = y + h - 0.2
    if title:
        ax.text(x + 0.15, ty, title, ha="left", va="center", fontsize=8.4, fontweight="semibold",
                color=INK)
        ty -= 0.25
    for i, line in enumerate(lines):
        ax.text(x + 0.15, ty - i * 0.22, line, ha="left", va="center", fontsize=7.6, color=INK_2)


def legend(ax, y, labels):
    x = 0.4
    for kind, text in labels:
        edge, face = KINDS[kind]
        ax.add_patch(FancyBboxPatch((x, y - 0.08), 0.3, 0.2, boxstyle="round,pad=0.01",
                                    linewidth=1.1, edgecolor=edge, facecolor=face))
        ax.text(x + 0.4, y + 0.02, text, ha="left", va="center", fontsize=8, color=INK_2)
        x += 0.55 + len(text) * 0.068


def save(fig, name):
    os.makedirs(FIGURES, exist_ok=True)
    out = os.path.join(FIGURES, name)
    fig.savefig(out, dpi=180, facecolor=SURFACE)
    plt.close(fig)
    print(f"wrote {out}")


def base_paper():
    height = 12.4
    fig, ax = setup("Base paper workflow",
                    "Ahmed, Zubair & Tawfik, “A privacy-preserving cloud storage framework…”, "
                    "Sci. Rep. 16:16697 (2026), Algorithms 1–7", height)
    lx, rx, w = 0.4, 6.2, 5.4
    top = height - 1.25
    lane_title(ax, lx, top, "A.  Upload a file")
    lane_title(ax, rx, top, "B.  Verify integrity, then download")
    top -= 0.45

    chain(ax, lx, top, w, [
        (1, "Generate the user's key bundle", [
            "ECC (brainpoolP256r1), ECDSA (secp256k1), Paillier 2048-bit,",
            "filename key; the bundle gets a UUID for key versioning"], "process", "client"),
        (2, "Encrypt and authenticate the file", [
            "C = IV ‖ AES-256-CBC(size ‖ file)",
            "tag = HMAC-SHA-256(C)   (encrypt-then-MAC)"], "process", "client"),
        (3, "Protect the key and sign", [
            "AES key wrapped with ECC (ECIES, fresh ephemeral key)",
            "ECDSA signature over SHA-256(file)"], "process", "client"),
        (4, "Encrypt the keywords", [
            "hashed keywords encrypted with Paillier,",
            "so files can be searched without revealing keywords"], "process", "client"),
        (5, "Store the encrypted chunks", [
            "5 storage nodes; node = SHA-256(fid ‖ i)[0:16] mod 5",
            "(each node is a folder of chunk files in the prototype)"], "untrusted", "storage nodes"),
        (6, "Save the encrypted metadata", [
            "MySQL: encrypted filename, wrapped key, signature,",
            "key id, access-control list"], "untrusted", "MySQL"),
        (7, "Register the fingerprint on the blockchain", [
            "registerFile(SHA-256(C), SHA-256(metadata)) on Ethereum",
            "about 243k gas; 287 ms on Ganache, 15.3 s on Sepolia"], "anchor", "smart contract"),
    ])

    y = chain(ax, rx, top, w, [
        (1, "Fetch and reassemble", [
            "read the chunks back from the storage nodes → C"], "untrusted", "storage nodes"),
        (2, "Recompute the fingerprint", ["h′ = SHA-256(C)"], "process", "client"),
        (3, "Ask the smart contract", [
            "verifyIntegrity / getFile: read-only, no gas,",
            "anyone can call it (public verification)"], "anchor", "smart contract"),
    ])
    cx = rx + w / 2
    down(ax, cx, y, y - GAP)
    y = diamond(ax, cx, y - GAP, 2.6, 0.95, "h′ equals the\nregistered hash?")
    mid = y + 0.475
    res_top = y - 0.45
    down(ax, cx, y, res_top, "yes")
    outcome(ax, cx, res_top, 1.6, "VERIFIED", "unchanged since upload", OK)
    branch(ax, (cx - 1.3, mid), (rx + 0.8, res_top), "never registered")
    outcome(ax, rx + 0.8, res_top, 1.5, "NOT_FOUND", "no record on chain", NEUTRAL)
    branch(ax, (cx + 1.3, mid), (rx + w - 0.8, res_top), "no")
    outcome(ax, rx + w - 0.8, res_top, 1.5, "TAMPERED", "content changed", BAD)
    y = res_top - 0.62
    down(ax, cx, y, y - GAP)
    y = step(ax, rx, y - GAP, w, 4, "Download (only after VERIFIED)", [
        "unwrap AES key → check HMAC → decrypt → check SHA-256",
        "and ECDSA signature; any failed check aborts"], "process", "client")

    note(ax, rx, y - 1.75, w, 1.45, [
        "• grantAccess / revokeAccess write permission events on-chain",
        "• On-chain events: FileRegistered, AccessGranted, AccessRevoked;",
        "   a verification is a read-only call and leaves no record",
        "• 10 third-party auditors drawn per round from a 60-node group",
    ], title="Also in the system")

    note(ax, 0.4, 0.55, 11.2, 0.72, [
        "Threat model: honest-but-curious provider (follows the protocol, tries to read data).  "
        "Tested on 6 Windows 11 PCs, MySQL, Ganache;",
        "300-node auditor network simulated; no commercial cloud.  One fingerprint per file, "
        "fixed at upload: no versions or history checks.",
    ])
    legend(ax, 0.22, [("process", "processing on the client"),
                      ("untrusted", "storage the provider controls"),
                      ("anchor", "trust anchor (blockchain)")])
    save(fig, "workflow_base_paper.png")


def ours():
    height = 12.4
    fig, ax = setup("Our framework workflow",
                    "Tamper-evident integrity verification and violation tracking "
                    "(this project: app/versioning.py, audit.py, checkpoints.py, checks.py)", height)
    lx, rx, w = 0.4, 6.2, 5.4
    top = height - 1.25
    lane_title(ax, lx, top, "A.  Every change: upload, new version, restore, delete")
    lane_title(ax, rx, top, "B.  System check: four layers")
    top -= 0.45

    y = chain(ax, lx, top, w, [
        (1, "Request", [
            "web interface (Flask, CSRF-protected) or command line"], "process", "app"),
        (2, "Write the bytes", [
            "object store, new random 32-hex ID; SHA-256 computed while writing",
            "restore: copy must match the old digest, else refused and logged"],
         "untrusted", "object store"),
        (3, "Record the version (one transaction)", [
            "SQLite BEGIN IMMEDIATE; the versions row keeps the reference digest",
            "rows are append-only; a deletion becomes a tombstone"], "untrusted", "SQLite"),
        (4, "Append to the signed history", [
            "canonical JSON incl. prev_hash; record_hash = SHA-256(record)",
            "tag = HMAC-SHA-256(audit key, record)"], "untrusted", "SQLite audit_log"),
        (5, "Commit", [
            "version rows and history record are saved together, or neither"],
         "process", "app"),
        (6, "Write a receipt (checkpoint)", [
            "every N records (default 1): sequence no. + head hash, signed",
            "with a separate checkpoint key; append-only (WORM in deployment)"],
         "anchor", "receipt store"),
    ])
    note(ax, lx, y - 1.5, w, 1.2, [
        "• Verifications and detected violations are logged the same way",
        "• Keys are kept outside the database (env or key files)",
        "• Receipts every 10 records: 2.6 ms vs 11.8 ms per event",
    ], title="Also in the system")

    y = chain(ax, rx, top, w, [
        (1, "File layer", [
            "re-hash every stored version against its reference digest",
            "→ INTACT / MODIFIED / MISSING / ERROR"], "untrusted", "object store"),
        (2, "History layer", [
            "walk the chain: sequence, prev_hash, record hash, HMAC",
            "→ SEQ_GAP, BAD_PREV_HASH, BAD_RECORD_HASH, BAD_HMAC"],
         "untrusted", "audit_log"),
        (3, "Metadata layer", [
            "rebuild expected files and versions from the history, compare",
            "→ UNAUDITED_*, *_ROW_REMOVED, REFERENCE_MISMATCH, …"],
         "untrusted", "SQLite tables"),
        (4, "Receipt layer", [
            "check the receipt chain and signatures; each must match the log",
            "→ LOG_TRUNCATED (rollback), CP_RECORD_MISMATCH, …"],
         "anchor", "receipt store"),
    ])
    cx = rx + w / 2
    down(ax, cx, y, y - GAP)
    y = diamond(ax, cx, y - GAP, 2.6, 0.95, "Any findings in\nany layer?")
    mid = y + 0.475
    res_top = y - 0.45
    branch(ax, (cx - 1.3, mid), (rx + 1.2, res_top), "no")
    outcome(ax, rx + 1.2, res_top, 2.0, "ALL LAYERS OK", "files and history intact", OK)
    branch(ax, (cx + 1.3, mid), (rx + w - 1.2, res_top), "yes")
    outcome(ax, rx + w - 1.2, res_top, 2.0, "VIOLATION", "reported per layer", BAD)
    y = res_top - 0.62
    down(ax, rx + w - 1.2, y, y - GAP)
    step(ax, rx, y - GAP, w, 5, "Explain and record", [
        "which file, version or record; for text, the changed lines and words",
        "the finding itself is appended to the signed history"], "process", "app")

    note(ax, 0.4, 0.55, 11.2, 0.72, [
        "Threat model: active insider who can edit files, database rows and history "
        "(levels A1–A5, C).  One Windows 11 PC, Python + SQLite;",
        "write-once receipt storage is simulated.  Detection: 92.9% of 870 trials "
        "(100% within the threat model) vs 27.6% for hash-only.",
    ])
    legend(ax, 0.22, [("process", "processing in the app"),
                      ("untrusted", "storage an insider can reach"),
                      ("anchor", "trust anchor (receipts, separate key)")])
    save(fig, "workflow_ours.png")


def main():
    base_paper()
    ours()


if __name__ == "__main__":
    main()
