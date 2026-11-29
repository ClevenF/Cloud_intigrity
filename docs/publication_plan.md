# Publication plan: conference paper and Q1 journal paper

Two outputs from one project. The conference paper comes first; the journal
paper extends it with at least 30% new material and cites it.

| | Conference paper | Q1 journal paper |
|---|---|---|
| Format | IEEE two-column, ≤ 6 pages | Journal template (Elsevier/Springer/IEEE), about 12–20 pages |
| Source | `paper/ieee/` | `paper/journal/` (to be created) |
| Status | Submittable: 6 pages (5⅓ used) with the measured base-paper comparison (S1, S2) | Planned |

## Shared work (strengthens both)

| # | Work | Status |
|---|---|---|
| S1 | Emulate the base paper's integrity mechanism (BA: per-version digests in an immutable registry) and run it through all 24 attacks | Done (`experiments/anchored.py`, run of 2026-11-29). BA: 58.6% overall; 100% (510/510) of attacks on files or digests, including the two that defeat V3; 0% (0/360) of history-only attacks. In the paper (Table I, Section VIII) |
| S2 | Emulate an immutable checkpoint store (V3A) to show what a blockchain/WORM anchor adds to V3 | Done, same run. V3A: 100% (840/840 possible attacks; the 30 checkpoint-tampering trials are prevented), 0 false positives. In the paper |
| S3 | Measure the real cost of anchoring checkpoints on a blockchain (local Ethereum node: Ganache/Anvil/Hardhat) as a function of checkpoint interval *I*, and compare with per-version registration | Done (`anchoring/`, `experiments/anchoring_cost.py`, results in `experiments/results/anchoring/`). Ganache 7.9.2, solc 0.8.28. Per transaction: BA registration 68,827 gas, deletion 29,012; checkpoint 75,782 (first 90,465); ~8 ms locally. Forged/stale checkpoints refused by the contract. Detection workload (42.7 audit records, 15.9 BA transactions per system): checkpoints cost 1.59x BA's gas at I=1, 1.05x at I=2, 0.49x at I=5, 0.29x at I=10. Follow-up for the journal: run V3A detection at I=5/10 (does the cheaper interval keep 100%?) |

## Journal-only work

| # | Work | Needs | Status |
|---|---|---|---|
| J1 | Real cloud object store (AWS S3 or compatible) for objects; latency with network cost | AWS account (user), small spend; or MinIO locally as a first step | To do |
| J2 | S3 Object Lock (compliance mode) as the checkpoint store; measure cost and verify that deletion is refused | AWS account | To do |
| J3 | Scale: 10^5–10^6 audit records, 10^3–10^4 files; incremental verification from the last checkpoint | — | Code done: `app/incremental.py` (verifier state, optional sampling), `experiments/scale.py`; tests in `tests/test_incremental.py`. Detection and timing runs: results in `experiments/results/scale/` |
| J4 | Concurrency: multiple writers, chain-fork prevention under load | — | Code done: `experiments/concurrency.py` (1–8 writer processes, I = 1/10, negative control with deferred locking); results in `experiments/results/concurrency/` |
| J5 | Security argument per layer (what each check guarantees under which assumption), written as propositions with proof sketches | — | Draft: `docs/security_argument.md` (P1–P7) |
| J6 | Full related work (restore the 6 verified references cut for the conference version, plus a structured search) and the full threat model with the expected detection matrix | Literature search | To do |
| J7 | Statistics: confidence intervals for every detection rate (Wilson), repeated performance runs on idle machine, variance reported | — | Done for detection: `experiments/stat_analysis.py` → `experiments/results/statistics/` (Wilson 95% CIs, exact McNemar tests). Performance: 3 repeat runs + `experiments/repeat_analysis.py` → `experiments/results/repeats/` |
| J8 | Signature-based checkpoints (Ed25519) for public verifiability; compare with HMAC | — | Optional |

## Target journals (check current quartile on scimagojr.com before choosing)

- More reachable, open access (article fee): IEEE Access; Scientific Reports (the base paper's venue).
- Harder, usually no fee for subscription publishing: Computers & Security; Future Generation Computer Systems; Journal of Network and Computer Applications; IEEE Transactions on Cloud Computing.

Check each journal's policy on extended conference papers before submitting.

## Order of work

1. Conference: update the paper with S1/S2 results, recompile (done 2026-11-29), submit (user: authors, repository URL, Overleaf build, venue).
2. S3 (blockchain anchoring cost), then J3, J4, J7 (no external accounts needed).
3. J1/J2 once an AWS account (or MinIO for a first version) is available.
4. J5, J6, then write the journal version.
