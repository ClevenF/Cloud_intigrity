"""Cost of anchoring integrity data on a local Ethereum chain (shared work item S3).

Both anchoring designs run on the same chain, client and machine:

* BA  - the base paper's mechanism: one transaction per new version
        (DigestRegistry.register) and one per authorised deletion (markDeleted).
* V3A - our checkpoints on chain: one transaction (CheckpointAnchor.anchor) per
        I audit records, each covering every record before it.

Gas is deterministic and independent of hardware, so it is the comparable cost.
Latency is the local round trip (send, then mined receipt) on Ganache with
instant mining, the setting of the base paper's 287.5 ms figure; it excludes the
block time of a public chain (about 12 s on Ethereum), which affects both designs
equally per transaction. Reads (eth_call) cost no gas; their latency is reported
because verification reads every registry entry (BA) or every checkpoint (V3A).

Usage:  python -m experiments.anchoring_cost [--reps 200] [--out DIR]
Needs:  Node.js, and `npm install` once in anchoring/ (pinned Ganache and solc).
"""
import argparse
import csv
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANCHORING = ROOT / "anchoring"
GANACHE_CLI = ANCHORING / "node_modules" / "ganache" / "dist" / "node" / "cli.js"
CONTRACTS = ANCHORING / "build" / "contracts.json"
DEFAULT_OUT = ROOT / "experiments" / "results" / "anchoring"
INTERVALS = (1, 2, 5, 10, 20, 50, 100)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# --- a minimal JSON-RPC client ---------------------------------------------------------

class Chain:
    def __init__(self, url):
        self.url = url
        self._id = 0

    def rpc(self, method, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method,
                           "params": list(params)}).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            reply = json.load(resp)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def transact(self, sender, to, data, gas=3_000_000):
        """Send a transaction and wait for its receipt; return (receipt, latency_ms)."""
        tx = {"from": sender, "data": data, "gas": hex(gas)}
        if to:
            tx["to"] = to
        start = time.perf_counter()
        tx_hash = self.rpc("eth_sendTransaction", tx)
        receipt = None
        while receipt is None:
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
        latency = (time.perf_counter() - start) * 1000
        if int(receipt["status"], 16) != 1:
            raise RuntimeError(f"transaction reverted: {receipt}")
        return receipt, latency

    def call(self, to, data):
        start = time.perf_counter()
        result = self.rpc("eth_call", {"to": to, "data": data}, "latest")
        return result, (time.perf_counter() - start) * 1000


def word(value):
    """ABI-encode one static argument (int or 32-byte hex string) as 64 hex digits."""
    if isinstance(value, int):
        return f"{value:064x}"
    value = value[2:] if value.startswith("0x") else value
    assert len(value) == 64, value
    return value


def calldata(contract, signature, *args):
    return "0x" + contract["selectors"][signature] + "".join(word(a) for a in args)


def digest(*parts):
    import hashlib
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


# --- Ganache lifecycle -----------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_ganache():
    if not GANACHE_CLI.exists():
        sys.exit("Ganache is not installed: run `npm install` in anchoring/ first.")
    port = free_port()
    proc = subprocess.Popen(
        ["node", str(GANACHE_CLI), "--server.host", "127.0.0.1", "--server.port", str(port),
         "--wallet.deterministic", "--wallet.totalAccounts", "2", "--logging.quiet",
         "--chain.hardfork", "shanghai", "--miner.instamine", "eager"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    chain = Chain(f"http://127.0.0.1:{port}")
    for _ in range(300):
        if proc.poll() is not None:
            sys.exit(f"Ganache exited: {proc.stderr.read().decode(errors='replace')}")
        try:
            chain.rpc("eth_chainId")
            return proc, chain
        except OSError:
            time.sleep(0.1)
    proc.kill()
    sys.exit("Ganache did not start within 30 s.")


def ganache_version():
    pkg = ANCHORING / "node_modules" / "ganache" / "package.json"
    return json.loads(pkg.read_text(encoding="utf-8"))["version"]


# --- measurements ----------------------------------------------------------------------

def deploy(chain, sender, contract):
    receipt, latency = chain.transact(sender, None, contract["bytecode"])
    return receipt["contractAddress"], int(receipt["gasUsed"], 16), latency


def measure(chain, sender, contracts, reps, rows):
    registry, anchor = contracts["DigestRegistry"], contracts["CheckpointAnchor"]
    reg_addr, gas, ms = deploy(chain, sender, registry)
    rows.append({"design": "BA", "operation": "deploy", "rep": 0, "gas": gas, "ms": ms})
    cp_addr, gas, ms = deploy(chain, sender, anchor)
    rows.append({"design": "V3A", "operation": "deploy", "rep": 0, "gas": gas, "ms": ms})

    log(f"  BA: {reps} version registrations and deletions")
    for i in range(reps):
        file_id, version = digest("file", i // 3), i % 3 + 1
        data = calldata(registry, "register(bytes32,uint32,bytes32)", file_id, version,
                        digest("content", i))
        receipt, ms = chain.transact(sender, reg_addr, data)
        rows.append({"design": "BA", "operation": "register_version", "rep": i,
                     "gas": int(receipt["gasUsed"], 16), "ms": ms})
    for i in range(0, reps, 3):  # delete the first version of every file
        data = calldata(registry, "markDeleted(bytes32,uint32)", digest("file", i // 3), 1)
        receipt, ms = chain.transact(sender, reg_addr, data)
        rows.append({"design": "BA", "operation": "mark_deleted", "rep": i,
                     "gas": int(receipt["gasUsed"], 16), "ms": ms})
    for i in range(reps):
        data = calldata(registry, "get(bytes32,uint32)", digest("file", i // 3), i % 3 + 1)
        _, ms = chain.call(reg_addr, data)
        rows.append({"design": "BA", "operation": "read_entry", "rep": i, "gas": 0, "ms": ms})

    log(f"  V3A: {reps} checkpoints")
    for i in range(reps):
        data = calldata(anchor, "anchor(uint64,bytes32)", i + 1, digest("record", i))
        receipt, ms = chain.transact(sender, cp_addr, data)
        rows.append({"design": "V3A", "operation": "anchor_checkpoint" if i else "anchor_first",
                     "rep": i, "gas": int(receipt["gasUsed"], 16), "ms": ms})
    for i in range(reps):
        _, ms = chain.call(cp_addr, calldata(anchor, "at(uint256)", i))
        rows.append({"design": "V3A", "operation": "read_checkpoint", "rep": i, "gas": 0, "ms": ms})

    log("  V3A: rejected writes (non-increasing seq, wrong sender)")
    other = chain.rpc("eth_accounts")[1]
    for label, frm, seq in (("anchor_stale_seq", sender, 1), ("anchor_wrong_sender", other, reps + 1)):
        data = calldata(anchor, "anchor(uint64,bytes32)", seq, digest("forged", seq))
        try:
            chain.transact(frm, cp_addr, data)
            refused = False
        except RuntimeError:
            refused = True
        rows.append({"design": "V3A", "operation": label, "rep": 0, "gas": 0, "ms": 0,
                     "refused": refused})
    count, _ = chain.call(cp_addr, calldata(anchor, "count()"))
    assert int(count, 16) == reps, count


def interval_sweep(chain, sender, contracts, records, rows):
    """Anchor a log of `records` audit records once every I records, on a fresh contract."""
    anchor = contracts["CheckpointAnchor"]
    for interval in INTERVALS:
        addr, _, _ = deploy(chain, sender, anchor)
        total_gas, total_ms, txs = 0, 0.0, 0
        for seq in range(interval, records + 1, interval):
            receipt, ms = chain.transact(sender, addr, calldata(anchor, "anchor(uint64,bytes32)", seq,
                                                                 digest("record", seq)))
            total_gas += int(receipt["gasUsed"], 16)
            total_ms += ms
            txs += 1
        rows.append({"interval": interval, "records": records, "transactions": txs,
                     "total_gas": total_gas, "gas_per_record": total_gas / records,
                     "total_ms": total_ms, "ms_per_record": total_ms / records})


def workload_counts(seeds):
    """Transactions each design needs for the detection experiment's text workload.

    BA: one registration per version ever created and one per authorised deletion.
    V3A: one per checkpoint actually written by the framework at interval I (the
    framework checkpoints after an operation once I records are unanchored, so a
    batch of verification records can be covered by one checkpoint).
    """
    import tempfile

    from app import db
    from experiments.env import build_env, remove_tree

    rows = []
    work = Path(tempfile.mkdtemp(prefix="anchoring-workload-"))
    try:
        for seed in seeds:
            for interval in INTERVALS:
                env, _ = build_env(work / "sys", seed=seed, interval=interval)
                versions = db.all_versions(env.svc.conn)
                rows.append({"seed": seed, "interval": interval,
                             "audit_records": db.count_audit_records(env.svc.conn),
                             "versions": len(versions),
                             "deletions": sum(v["deleted_at"] is not None for v in versions),
                             "checkpoints": len(env.svc.checkpoints.read_lines())})
                env.destroy()
    finally:
        remove_tree(work)
    return rows


def workload_table(counts, rows):
    gas = {(r["design"], r["operation"]): [] for r in rows if "refused" not in r}
    for r in rows:
        if "refused" not in r:
            gas[(r["design"], r["operation"])].append(r["gas"])
    med = {k: statistics.median(v) for k, v in gas.items()}
    register, delete = med[("BA", "register_version")], med[("BA", "mark_deleted")]
    first, later = med[("V3A", "anchor_first")], med[("V3A", "anchor_checkpoint")]
    base = [r for r in counts if r["interval"] == INTERVALS[0]]
    n = len(base)
    ba_tx = sum(r["versions"] + r["deletions"] for r in base) / n
    ba_gas = sum(r["versions"] * register + r["deletions"] * delete for r in base) / n
    records = sum(r["audit_records"] for r in base) / n
    table = [{"Design": "BA (per version)", "Interval I": "", "Audit records": f"{records:.1f}",
              "Transactions per system": f"{ba_tx:.1f}", "Gas per system": f"{ba_gas:.0f}",
              "Relative to BA": "1.00"}]
    for interval in INTERVALS:
        sub = [r for r in counts if r["interval"] == interval]
        if not all(r["checkpoints"] for r in sub):
            continue  # some logs are shorter than I: nothing anchored, nothing protected
        tx =sum(r["checkpoints"] for r in sub) / len(sub)
        g = sum(first + (r["checkpoints"] - 1) * later if r["checkpoints"] else 0 for r in sub) / len(sub)
        table.append({"Design": "V3A (checkpoints)", "Interval I": interval,
                      "Audit records": f"{sum(r['audit_records'] for r in sub) / len(sub):.1f}",
                      "Transactions per system": f"{tx:.1f}", "Gas per system": f"{g:.0f}",
                      "Relative to BA": f"{g / ba_gas:.2f}"})
    return table


# --- tables ----------------------------------------------------------------------------

def summarise(rows):
    out = []
    keys = sorted({(r["design"], r["operation"]) for r in rows if "refused" not in r})
    for design, op in keys:
        sub = [r for r in rows if r["design"] == design and r["operation"] == op]
        ms = [r["ms"] for r in sub]
        gas = [r["gas"] for r in sub]
        out.append({"Design": design, "Operation": op, "n": len(sub),
                    "Gas (median)": int(statistics.median(gas)), "Gas (min)": min(gas),
                    "Gas (max)": max(gas), "Latency median (ms)": f"{statistics.median(ms):.2f}",
                    "Latency p95 (ms)": f"{sorted(ms)[max(0, int(0.95 * len(ms)) - 1)]:.2f}"})
    for r in rows:
        if "refused" in r:
            out.append({"Design": r["design"], "Operation": r["operation"], "n": 1,
                        "Gas (median)": "", "Gas (min)": "", "Gas (max)": "",
                        "Latency median (ms)": "refused" if r["refused"] else "ACCEPTED",
                        "Latency p95 (ms)": ""})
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
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reps", type=int, default=200, help="transactions per operation")
    parser.add_argument("--records", type=int, default=1000, help="audit records in the interval sweep")
    parser.add_argument("--systems", type=int, default=30, help="workload systems (seeds 1000...)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    build = json.loads(CONTRACTS.read_text(encoding="utf-8"))
    contracts = build["contracts"]
    args.out.mkdir(parents=True, exist_ok=True)

    started = time.perf_counter()
    proc, chain = start_ganache()
    try:
        sender = chain.rpc("eth_accounts")[0]
        log("Warm-up")
        for _ in range(20):
            deploy(chain, sender, contracts["CheckpointAnchor"])
        log("Per-transaction cost")
        rows, sweep = [], []
        measure(chain, sender, contracts, args.reps, rows)
        log(f"Interval sweep over {args.records} records")
        interval_sweep(chain, sender, contracts, args.records, sweep)
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    log(f"Workload: transactions per system ({args.systems} systems x {len(INTERVALS)} intervals)")
    counts = workload_counts(range(1000, 1000 + args.systems))
    workload = workload_table(counts, rows)
    write_csv(args.out / "raw_workload_counts.csv", counts)
    write_csv(args.out / "workload.csv", workload)

    summary = summarise(rows)
    sweep_table = [{"Interval I": r["interval"], "Transactions": r["transactions"],
                    "Gas per audit record": f"{r['gas_per_record']:.0f}",
                    "Chain time per audit record (ms)": f"{r['ms_per_record']:.3f}"} for r in sweep]
    write_csv(args.out / "raw_transactions.csv", rows)
    write_csv(args.out / "raw_interval_sweep.csv", sweep)
    write_csv(args.out / "per_transaction.csv", summary)
    write_csv(args.out / "interval_sweep.csv", sweep_table)
    env = {"run_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "os": platform.platform(), "python": platform.python_version(),
           "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip(),
           "ganache": ganache_version(), "solc": build["compiler"],
           "optimizer": build["settings"]["optimizer"], "evm": build["settings"]["evmVersion"],
           "reps": args.reps, "records": args.records, "systems": args.systems}
    (args.out / "environment.json").write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
    elapsed = (time.perf_counter() - started) / 60
    (args.out / "summary.md").write_text(
        f"# Anchoring cost on a local Ethereum chain\n\nGenerated by "
        f"`python -m experiments.anchoring_cost` in {elapsed:.1f} min. All values are measured.\n\n"
        "## Environment\n\n" + markdown([{"Key": k, "Value": v} for k, v in env.items()])
        + "\n## Per transaction\n\n" + markdown(summary)
        + "\n## Checkpoint interval\n\n" + markdown(sweep_table)
        + "\n## Detection workload (text): transactions and gas per system\n\n"
        + markdown(workload), encoding="utf-8")
    log(f"Done in {elapsed:.1f} min; results in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
