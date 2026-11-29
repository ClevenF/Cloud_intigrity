# Journal version: outline and sources

Extended version of the conference paper (`paper/ieee/`). Target: 12–20 pages in the
chosen journal's template (see `docs/publication_plan.md` for candidates). The journal
version must cite the conference paper and add at least 30% new material; the
"New" column marks what the conference paper does not contain.

Working title: *Anchoring the History, Not Just the Data: Tamper-Evident Versioned
Cloud Storage with Authenticated Audit Logs, Checkpoints and Incremental Verification*

| § | Section | Content | Source | New |
|---|---|---|---|---|
| 1 | Introduction | Problem (references and history are as attackable as data); base paper's gap; contributions (6, below) | conf. §I | partly |
| 2 | Related work | Integrity auditing (PDP/PoR); blockchain-based auditing 2017–2025; tamper-evident/secure logging incl. Nitro (CCS 2025), Custos; rollback and fork consistency (SUNDR, LCM, VICOS); provenance; positioning table | conf. §II + `docs/literature_search_j6.md` (verify first) | yes |
| 3 | System and threat model | Assets, trust boundaries, A1–A5 and C, assumptions, full expected-detection matrix | `docs/threat_model.md` | yes (full matrix) |
| 4 | Design | File layer, versioning, canonical records, chain + HMAC, checkpoints, layered check; on-chain checkpoint contract; incremental verifier | conf. §IV + `app/incremental.py`, `anchoring/contracts/` | yes (on-chain, incremental) |
| 5 | Security analysis | Propositions P1–P7 with proof sketches; summary table | `docs/security_argument.md` | yes |
| 6 | Implementation | Prototype, tests (237), experiment harness, contracts, reproducibility | conf. §V | partly |
| 7 | Evaluation setup | Platform, workloads, variants B0–V3, BA, V3A, V3I; statistics (Wilson, McNemar, repeated runs) | conf. §VI + J7 | partly |
| 8.1 | Detection and ablation | Table I with CIs; McNemar; per-attack matrix (appendix) | `results/tables`, `results/statistics` | CIs, tests |
| 8.2 | Comparison with the base paper's mechanism | BA vs V3 vs V3A by attack target | `results/tables/04_*` | (in conf. briefly) |
| 8.3 | Cost of on-chain anchoring | gas/latency per tx; interval sweep; workload: 1.59× BA at I=1 → 0.29× at I=10 | `results/anchoring` | yes |
| 8.4 | Checkpoint interval | detection vs I (Fig.) | conf. Fig. 2 | no |
| 8.5 | Latency and overhead | Table II + run-to-run variation (4 runs) | `results/tables`, `results/repeats` | variation |
| 8.6 | Scale and incremental verification | 10^4–10^6 records: full vs incremental time, sizes; detection of V3I/V3I-8 incl. sampling model vs measurement | `results/scale` | yes |
| 8.7 | Concurrent writers | throughput/latency for 1–8 processes; integrity after; deferred-lock control | `results/concurrency` | yes |
| 8.8 | Storage, memory, change reports | | conf. §VII-D | no |
| 9 | Discussion | What each mechanism buys; choosing I; full vs incremental checks; where to keep the verifier state; deployment options (blockchain, WORM/Object Lock, transparency log) | conf. §IX + new | partly |
| 10 | Limitations and future work | single machine; emulated BA; no cloud deployment (J1/J2 pending); static keys (J8) | | partly |
| 11 | Conclusion | | | |

## Contributions (journal)

1. A versioned storage framework that binds every version's reference digest into an
   HMAC-authenticated hash chain anchored by independent checkpoints (conf.).
2. A capability-graded threat model and 24-attack catalogue with an ablation (conf.),
   now with confidence intervals and paired significance tests.
3. A measured comparison with per-version anchoring as in the base paper, showing that
   data anchoring and history anchoring are complementary, and that checkpoints on an
   immutable store detect every possible attack in the catalogue.
4. The cost of anchoring checkpoints on Ethereum (Ganache) versus per-version
   registration, as a function of the checkpoint interval.
5. Incremental verification with a protected verifier state: cost proportional to new
   records, its exact blind spot, and probabilistic coverage by sampling.
6. A security argument per layer, and concurrency and scale results.

New material versus the conference paper: §2 (extended), §3 (full), §4 on-chain and
incremental parts, §5, §8.3, §8.6, §8.7, statistics and variation — well above 30%.

## Before writing

- [x] Timing batch finished (scale timing, concurrency, 3 performance repeats, variation) — 10^6 incremental anomaly under investigation
- [x] Verify J6 candidates (Crossref/arXiv); open: SUNDR, close 2026 preprint
- [ ] Choose the journal (template, length limit, policy on extended conference papers)
- [ ] Optional: J1/J2 (real S3 / MinIO, Object Lock) if an account is available
- [ ] Optional: V3A detection at I = 5 and 10 (does the cheaper on-chain interval keep 100%?)

## Status

First full draft: `main.tex` (elsarticle preprint, 25 pages). Red `\pending{}` marks: 10^6 incremental timing; V3A at I = 5/10; SUNDR citation.
