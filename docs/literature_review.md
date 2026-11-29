# Literature review, research gap and contribution

References are numbered as in [references.md](references.md). Every source
has been verified. Statements about a paper are limited to what the verified
listing, abstract or our reading of the base paper supports.

## 1. Base paper

Ahmed, Zubair & Tawfik (Sci. Rep. 2026; [references.md](references.md), entry 1)
build a privacy-preserving cloud store: AES-256-CBC with HMAC-SHA-256, ECIES
key encapsulation, ECDSA signatures and Paillier-encrypted keywords. Their
integrity mechanism registers one SHA-256 hash of each ciphertext (and a
metadata hash) in an Ethereum `FileRegistry` contract and later compares the
recomputed hash with it. Registration is a one-time transaction per file
(287.5 ms on Ganache, 15.3 s on Sepolia). The adversary is honest-but-curious.
They report 100% detection over 500 integrity challenges but no graded
attackers, false-positive rates or ablation, and no version history or record
of content changes. See [base_paper_analysis.md](base_paper_analysis.md).

The first draft of this project was built on Imran et al. (PLOS ONE 2017),
which checks integrity by comparing coarse-grained provenance with item
metadata and avoids cryptography. It remains in the paper as related work on
provenance-based checking; see [imran_2017_analysis.md](imran_2017_analysis.md).
Reference numbers in the rest of this file follow the October 2026 draft
(Imran et al. = [1]); the paper's own numbering is in `paper/ieee/refs.bib`.

## 2. Related work by theme

**Remote integrity proofs (PDP/POR).** Provable data possession [12] and
proofs of retrievability [13] let a client check that an untrusted server
still holds a file without downloading it, using sampled blocks and
homomorphic tags. Dynamic PDP [14] adds updates. Privacy-preserving public
auditing [15] delegates checks to a third-party auditor. These schemes answer
"does the server still hold my data?" efficiently at scale. They do not keep
a version history or explain *what* changed. Our framework is local and
re-hashes every byte: it is not a substitute for PDP/POR, and it addresses a
different question (history and violation tracking).

**File integrity checkers.** Tripwire [16] established the reference-digest
approach: hash the files, store the digests, compare later. This is our
baseline (B0). Its known weakness, that the reference database must itself
be protected, is the starting point of this work.

**Secure audit logging.** Bellare and Yee introduced forward integrity for
audit logs [2]. Schneier and Kelsey [3] protect log entries on an untrusted
machine with hash chains and evolving MAC keys. Snodgrass et al. [4] detect
tampering of audit logs inside a DBMS with cryptographically strong one-way
hash functions. Ma and Tsudik [5] give forward-secure
sequential aggregate authentication with public verifiability. Crosby and
Wallach [6] replace linear hash chains with Merkle history trees for
logarithmic proofs, a design later refined in Certificate Transparency [18].
Haber and Stornetta's linked time-stamping [17] is the origin of chaining a
record to its predecessor. In practice, AWS CloudTrail [23] signs hourly
digest files that hash the delivered logs and include the previous digest's
signature.

*Implication:* hash chaining, MAC authentication and periodic signed
checkpoints of the log head are **established techniques**. None of them is
claimed as new here.

**Secure and cloud provenance.** PASS [8] collects provenance automatically
in the storage system. Hasan et al. [7] protect provenance chains against
history forgery, i.e. insertion and removal of events. CamFlow [9] captures
whole-system provenance for PaaS environments. ProvChain [10] anchors cloud
provenance in a blockchain. SecLaaS [11] stores cloud logs with proofs of
past logs for forensics.

**Write-once storage and external anchors.** Compliance-mode object locks
[24] prevent overwrite and deletion during a retention period. Transparency
logs [18] and time-stamping [17] provide anchors outside the operator's
control. These are the mechanisms our threat model requires for the
checkpoint store (Assumption 3).

## 3. Comparison with the closest work

| Capability | [1] Imran | [16] Tripwire | [3] Schneier–Kelsey | [6] Crosby–Wallach | [7] Hasan | [10] ProvChain | **This work** |
|---|---|---|---|---|---|---|---|
| Content-bound file check (hash) | no | yes | – | – | not known | – | **yes** |
| Version history with restore | no | no | – | – | – | – | **yes** |
| Line/word-level change report | no (acknowledged) | no | – | – | – | – | **yes, text only** |
| Tamper-evident operation history | no | no | yes | yes | yes | yes | **yes** |
| Reference metadata bound into that history | – | no | – | – | not known | – | **yes** |
| Independent anchor against truncation/rollback | no | no | trusted server (as characterised in [5]) | auditors who challenge the logger | not known | blockchain | **checkpoint store (assumed WORM)** |
| Public verifiability | – | – | no | yes | not known | not known | **no (HMAC)** |
| Ablation of each mechanism under graded attackers | no | no | no | no | not known | not known | **yes** |

"–" means not applicable or not determinable from the verified sources.
"Not known" means we could not verify it from the sources read.

## 4. Research gap

Independently identified gaps in [1] (see base_paper_analysis.md, G1–G5):
integrity is judged on metadata attributes, not content (G1); the provenance
record is neither authenticated nor tamper-evident (G2); there is no
protection of ordering or completeness (G3); there are no detection metrics
(G4); and there is no version preservation (G5).

In the wider literature, each mechanism exists, but we did not find an
evaluation that does all of the following, for a provenance-style
file-integrity system:

1. measures **which attacker capability each mechanism defeats** (an
   ablation from plain reference digests up to independent checkpoints),
2. under one reproducible set of simulated attacks, **including attacks
   designed to succeed**, and
3. reports the **overhead each mechanism adds** relative to a hash-only
   baseline on the same storage and hashing code.

This is a gap in evidence and evaluation, not in cryptographic technique.
Our search was not exhaustive: one targeted search per topic, plus reading
the base paper. A systematic review could find closer work.

## 5. Research question and hypotheses

**RQ.** How much additional detection coverage do (a) binding reference
metadata into a hash-chained log, (b) authenticating that log with HMAC, and
(c) independent checkpoints each provide over plain SHA-256 reference
digests, and at what latency and storage cost?

- **H1 (coverage).** Under the capability levels A1–A4 (Section 3 of the
  threat model), the full framework (V3) detects every simulated attack,
  while the baseline (B0) detects only object-level (A1) attacks.
- **H2 (ablation).** Each added mechanism strictly increases coverage. V1
  adds metadata substitution and naive log edits, V2 adds rewritten chains,
  and V3 adds truncation, rollback and rewrites with a stolen audit key.
- **H3 (no false positives).** None of the variants reports a finding on
  an unattacked system after a realistic workload of uploads, updates,
  restores, deletions and verifications.
- **H4 (overhead).** The framework's added latency per operation is
  bounded by a size-independent constant (bookkeeping and durability), so
  the relative overhead shrinks as file size grows. Audit-history
  verification grows linearly with the number of records.

Each hypothesis can be rejected by the experiments. For H1 and H2, a single
undetected in-scope trial rejects it.

## 6. Contributions (claimed)

1. **A provenance-style integrity framework** that addresses gaps G1–G5 of
   [1]. It verifies content with SHA-256, keeps append-only versions with
   digest-checked restore, reports line- and word-level changes for text,
   and binds every version's reference metadata into an HMAC-authenticated,
   hash-chained log protected by independent checkpoints. The components
   are established techniques; the contribution is their integration and
   the layered, separately reported verification.
2. **A capability-graded threat model and attack suite.** It has 24
   simulated attacks from A1 to A5, including three that are expected to
   succeed, and an expectation matrix enforced by automated tests.
3. **A reproducible ablation evaluation** of detection rate, false
   positives, checkpoint interval, latency, storage and memory, against a
   standalone hash-only baseline, with raw data and scripts.
4. **A runnable open prototype** (Flask, SQLite) for teaching and further
   experiments.

**Not claimed:** new cryptography; security against a compromised host
writing future records; public verifiability; protection when the
checkpoint store is not write-once; any measurement on real cloud
infrastructure.
