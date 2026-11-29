# Publication plan: conference paper and Q1 journal paper

Two outputs from one project. The conference paper comes first; the journal
paper extends it with at least 30% new material and cites it.

| | Conference paper | Q1 journal paper |
|---|---|---|
| Format | IEEE two-column, ≤ 6 pages | Journal template (Elsevier/Springer/IEEE), about 12–20 pages |
| Source | `paper/ieee/` | `paper/journal/` (elsarticle) |
| Status | Submittable: 6 pages with the measured base-paper comparison (S1, S2) and the CHAF preprint cited | Full draft (`paper/journal/main.tex`, 28 preprint pages, about 7,600 words without references), all results in, CHAF positioned; set up for Computers & Security; needs authors and the repository URL |

## Shared work (strengthens both)

| # | Work | Status |
|---|---|---|
| S1 | Emulate the base paper's integrity mechanism (BA: per-version digests in an immutable registry) and run it through all 24 attacks | Done (`experiments/anchored.py`, run of 2026-11-29). BA: 58.6% overall; 100% (510/510) of attacks on files or digests, including the two that defeat V3; 0% (0/360) of history-only attacks. In the paper (Table I, Section VIII) |
| S2 | Emulate an immutable checkpoint store (V3A) to show what a blockchain/WORM anchor adds to V3 | Done, same run. V3A: 100% (840/840 possible attacks; the 30 checkpoint-tampering trials are prevented), 0 false positives. In the paper |
| S3 | Measure the real cost of anchoring checkpoints on a blockchain (local Ethereum node: Ganache/Anvil/Hardhat) as a function of checkpoint interval *I*, and compare with per-version registration | Done (`anchoring/`, `experiments/anchoring_cost.py`, results in `experiments/results/anchoring/`). Ganache 7.9.2, solc 0.8.28. Per transaction: BA registration 68,827 gas, deletion 29,012; checkpoint 75,782 (first 90,465); ~8 ms locally. Forged/stale checkpoints refused by the contract. Detection workload (42.7 audit records, 15.9 BA transactions per system): checkpoints cost 1.59x BA's gas at I=1, 1.05x at I=2, 0.49x at I=5, 0.29x at I=10. Follow-up done (`experiments/results/anchor_interval/`): V3A 840/840 at I=5, 838/840 at I=10 (2 truncations entirely past the last checkpoint); BA unchanged 58.6%; V3 92.5% / 92.3% |

## Journal-only work

| # | Work | Needs | Status |
|---|---|---|---|
| J1 | Real cloud object store (AWS S3 or compatible) for objects; latency with network cost | AWS account (user), small spend; or MinIO locally as a first step | To do |
| J2 | S3 Object Lock (compliance mode) as the checkpoint store; measure cost and verify that deletion is refused | AWS account | To do |
| J3 | Scale: 10^5–10^6 audit records, 10^3–10^4 files; incremental verification from the last checkpoint | — | Detection done: V3I 100% on files/digests (incl. the 2 attacks V3 misses), 75.0% history-only; misses exactly the 3 predicted in-place attacks; V3I-8 sampling 20.0%/36.7% vs ~19%/34% predicted. Timing: 10^4 full 656 ms vs incremental(100 new) 31.8 ms (21x); 10^5 5.33 s vs 71.3 ms (75x). 10^6: the first run showed incremental flat at ~10 s; profiling (`experiments/scale_profile.py`) traced it to the prefix range count (9–12 s); fixed in 4c2d054 (total minus new records, ~90 ms). Re-run at 4c2d054: after 100 new records 20 / 30 / 131 ms vs full 0.53 / 6.5 / 111 s at 10^4 / 10^5 / 10^6 (846x at 10^6) |
| J4 | Concurrency: multiple writers, chain-fork prevention under load | — | Done (`experiments/results/concurrency/`): BEGIN IMMEDIATE, 1–8 processes, I=1/10: 0 failed ops, log = successful ops, clean checks; p95 22→360 ms (I=1). Deferred control: up to 73% ops failed (database is locked), still no fork (primary key) |
| J5 | Security argument per layer (what each check guarantees under which assumption), written as propositions with proof sketches | — | Draft: `docs/security_argument.md` (P1–P7) |
| J6 | Full related work and full threat model | Literature search | References verified via Crossref/arXiv (`docs/literature_search_j6.md`); 6 restored; in the draft. SUNDR verified. Close preprint CHAF (Li, Zhang, Gu 2026) read via the browser (`docs/browser_research_report_2026-11-29.md`): digital-asset audit events, unkeyed chain, signed checkpoints + WORM + external timestamp, no blockchain, no version binding, no truncation/rollback evaluation, not peer reviewed. Positioned in the journal (four differences) and cited in the conference paper. Nine new references added after Crossref/arXiv checks (2026-11-29) |
| J7 | Statistics: CIs, repeated performance runs, variance | — | Done. Detection: Wilson CIs + exact McNemar (`results/statistics/`). Performance: 4 runs (`results/repeats/variation.md`): added verify latency CV ≤ 9.3% at all sizes, upload/update ≤ 13.8% up to 1 MiB; at 8/32 MiB upload/update the added cost is within run-to-run noise |
| J8 | Signature-based checkpoints (Ed25519) for public verifiability; compare with HMAC | — | Optional |

## Target journals (from the browser report of 2026-11-29; SJR 2025)

- **First choice: Computers & Security.**
  - Q1, IF 6.8.
  - No fee on the subscription route.
  - Limit is 12,000 words including references; the draft is about 9,000.
  - Accepts LaTeX and preprints.
  - Fits a security topic well.
  - Its extended-conference policy was not stated on the guide page, so disclose the conference version in the cover letter.
- **Second choice: Journal of Information Security and Applications.** Q1, hybrid (no fee on the subscription route), applied security.
- **Alternative: Future Generation Computer Systems.**
  - Q1, no fee on the subscription route.
  - At most 18 pages.
  - An extended conference paper needs 40% new contributions, a different title and a cover letter.
- **More selective: IEEE Transactions on Cloud Computing.** Needs at least 35% new material.
- **Fee-only (open access):** IEEE Access (USD 2,075–2,160) and Scientific Reports (up to USD 2,850).

## Conference venues (deadlines from official pages unless noted)

| Venue | Deadline | Pages | Notes |
|---|---|---|---|
| IEEE CONECCT 2027 (13th), Bangalore | 15 Dec 2026; notification 15 Feb 2027 (ieee-conecct.org home page and Conference Partner agree). Conference 29–31 Jul 2027 per ieee-conecct.org; an aggregator says 13 Mar 2027 | 6–8 (2026 edition) | Best fit. The 2026 edition had a "Cybersecurity and Blockchain Integrity" track; the 2027 site shows only 7 focus areas, with "Computing & Software Systems" the closest. ieee-conecct.org (checked 2026-11-29): call for papers, tracks and registration pages return 404; IEEE Xplore link is a placeholder; 2027.connect.ieeebangalore.org returns 403. Submit only through a link from IEEE Bangalore Section or conferences.ieee.org |
| IEEE ICBC 2027, Toronto | 3 Dec 2026 | Full up to 8, short up to 4 | Double-blind (needs an anonymised version); must be presented in person; strong blockchain fit |
| IEEE COMPSAC 2027, Tokyo | 31 Jan 2027 (workshops 15 Apr 2027) | Short and workshop papers 6 | IEEE Computer Society; has security and blockchain symposia |
| IEEE COEP CON 2027, Pune | 31 Mar 2027 | Not stated | In India; Xplore inclusion not stated yet |

Gone or not yet announced: INDICON 2026, NCC 2027, CCGrid 2027, ICCCNT 2027, I2CT 2027, IEEE CLOUD 2027.

## Order of work

1. Conference: update the paper with S1/S2 results, recompile (done 2026-11-29), submit (user: authors, repository URL, Overleaf build, venue).
2. S3 (blockchain anchoring cost), then J3, J4, J7 (no external accounts needed).
3. J1/J2 once an AWS account (or MinIO for a first version) is available.
4. J5, J6, then write the journal version.
