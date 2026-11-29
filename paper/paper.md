# A Lightweight Tamper-Evident Framework for Cloud Data Integrity Verification and Violation Tracking

*Research paper draft, structured for an IEEE conference format (see
`paper/README.md` for converting it to the IEEE template).*

**Authors:** [Author name], [Affiliation], [email]

---

## Abstract

Hash-based integrity checking detects changes to stored files only as long as
the reference digests themselves are trustworthy. Provenance-based schemes for
cloud storage, such as the one by Imran et al. (2017), record an operation
history but do not bind it to file content or protect it against an attacker
who can write to the storage. We present a lightweight framework that combines
SHA-256 content verification, append-only versioning with line- and word-level
change reports, an HMAC-authenticated hash-chained audit log that binds every
version's reference metadata, and independent authenticated checkpoints of the
log head. The components are established techniques; our contribution is their
integration into a layered check that reports file, metadata, audit-log and
checkpoint violations separately, and a reproducible ablation evaluation
against a hash-only baseline under a capability-graded threat model with 24
simulated attacks. Over 870 attack trials, the hash-only baseline detected
27.6% of attacks (all of them storage-only attacks), while the full
framework detected 92.9% overall and 100% of the attacks inside its threat
model. Neither showed false positives on 60 clean systems. The two
undetected attack classes, rollback combined with deletion of checkpoints and
an attacker holding every key, are undetectable by construction. They show
that the checkpoint store must be write-once. The framework added a roughly
constant 10–15 ms per operation, which is 1.3–1.4× the baseline at 32 MiB.
Most of that cost comes from synchronously writing a checkpoint after every
operation; checkpointing every 10 records reduces the cost of recording an
event from 11.8 ms to 2.6 ms but opens a window in which recent records are
unprotected.

**Keywords:** cloud storage, data integrity, tamper-evident logging, audit
trail, provenance, HMAC, hash chain, checkpoints, version control

---

## I. Introduction

Organisations increasingly store business records in cloud object stores
operated by third parties. The data owner needs to know whether stored files
are still exactly what was uploaded, and if not, *what* changed and *when* the
change was noticed. The classic answer is to compute a cryptographic digest of
each file at upload time and to compare it later [16]. This works only while
the reference digests are trustworthy. An attacker with write access to both
the files and the metadata database can replace a file and its reference
digest together, leaving nothing to detect.

Provenance-based integrity checking addresses the "history" part of the
problem. Imran et al. [1] record coarse-grained provenance (file name, size,
owner, location and operation timestamps) at the client, middleware and server
layers of a cloud, and check integrity by comparing that provenance with the
stored items' metadata. The scheme deliberately avoids cryptographic hashing
and key management to keep overhead low. By the authors' own account it
cannot report what was changed inside a document. In our reading, it neither
binds its records to file content nor protects the records themselves, which
are stored next to the data.

This paper asks how far that design can be strengthened with
well-understood, lightweight mechanisms, and what each mechanism costs. We
make four contributions:

1. A framework that adds content-bound SHA-256 verification, append-only
   versioning with digest-checked restore, line- and word-level change reports
   for text, an HMAC-SHA-256 authenticated hash-chained audit log that carries
   each version's reference metadata, and independent checkpoints of the log
   head under a second key (Sections IV–VI).
2. A capability-graded threat model, from storage-only write access up to
   possession of every key, with 24 simulated attacks, including three that
   are expected to succeed (Section V).
3. A reproducible ablation evaluation that measures the detection coverage
   each mechanism adds over a hash-only baseline, false positives, the effect
   of the checkpoint interval, and latency, storage and memory overhead
   (Sections VII–VIII).
4. An open, runnable prototype with 199 automated tests.

We do not claim new cryptography. Hash chains, MACs and signed checkpoints are
established (Section II). The contribution is the integration, the layered
reporting, and the evidence.

## II. Background and Related Work

**Remote integrity proofs.** Provable data possession [12] and proofs of
retrievability [13] let a client verify that an untrusted server still holds
a file without downloading it. Later work supports dynamic updates [14] and
privacy-preserving public auditing [15]. These schemes scale to large archives
but do not maintain a version history or explain what changed. Our framework
re-hashes complete objects locally. It complements rather than replaces them.

**File integrity checking.** Tripwire [16] popularised comparing files against
a database of reference digests. This is our baseline. Its weak point is the
reference database itself.

**Secure audit logs.** Bellare and Yee introduced forward integrity for audit
logs [2]. Schneier and Kelsey [3] protect logs on untrusted machines with hash
chains and evolving keys. Snodgrass et al. [4] detect tampering of audit logs
within a DBMS using one-way hash functions. Ma and Tsudik [5] provide
forward-secure, publicly verifiable aggregate authentication. Crosby and
Wallach [6] replace linear chains with Merkle history trees, a design later
refined by Certificate Transparency [18]. The idea of linking each record to
its predecessor goes back to linked time-stamping [17]. In production, AWS
CloudTrail [23] signs hourly digest files that include the previous digest's
signature.

**Secure and cloud provenance.** PASS [8] collects provenance within the
storage system. Hasan et al. [7] prevent forgery of provenance chains. CamFlow
[9] captures whole-system provenance for PaaS. ProvChain [10] anchors cloud
provenance in a blockchain. SecLaaS [11] preserves proofs of cloud logs for
forensic use.

**Positioning.** Relative to [1], we bind content digests into the history,
authenticate and anchor that history, and add fine-grained change reports,
which [1] lists as future work. Relative to the secure-logging literature, we
use simpler primitives (one static HMAC key, linear chain, external
checkpoints), and we contribute an evaluation that isolates each mechanism's
effect on a file-integrity system under graded attackers. We did not find
such an ablation in the verified sources; our search was targeted, not
systematic.

## III. Problem Statement and Research Questions

Given an object store and a metadata database that an attacker may be able to
modify, the data owner wants to (i) detect unauthorised modification,
deletion or substitution of any stored version, (ii) detect unauthorised
modification, insertion, deletion, reordering, truncation or rollback of the
operation history, (iii) learn what changed between versions of a text file,
and (iv) pay little in latency and storage for this.

**RQ.** How much detection coverage do (a) binding reference metadata into a
hash-chained log, (b) authenticating the log with HMAC, and (c) independent
checkpoints each add over plain SHA-256 reference digests, and at what cost?

- **H1:** Under attackers A1–A4 (Section V), the full framework detects
  every simulated attack, while the baseline detects only object-level (A1)
  attacks.
- **H2:** Each mechanism strictly increases coverage.
- **H3:** No variant reports a finding on an unattacked system after a
  realistic workload.
- **H4:** The framework's added latency per operation is a size-independent
  constant, so relative overhead falls as file size grows. History
  verification time grows linearly with the number of audit records.

## IV. Proposed Framework

![Architecture](../docs/figures/architecture.png)

*Fig. 1. Architecture. Orange: storage the attacker may write. Green:
independent trust anchor.*

**Storage and file integrity.** Each upload is streamed to a temporary file,
hashed with SHA-256 [21] during the same pass, and renamed into place under a
random 128-bit object identifier. User-supplied names are never used as
paths. Verification re-hashes the object and reports `INTACT`, `MODIFIED`,
`MISSING` or `ERROR`.

**Versioning and change detection.** Versions are append-only. An update
creates version *n*+1. A restore of version *k* creates a new version whose
bytes are copied *and re-hashed while copying*. If the copy does not match
*k*'s reference digest, it is discarded and the refusal is logged, so
tampered content is never re-certified. An authorised deletion removes the
bytes but keeps the version's record. For UTF-8 text up to 512 KiB, versions
are compared line by line with Python's difflib [25]. Lines changed in place
are paired and compared word by word. Comparisons run only on bytes whose
digest was verified immediately before. Other formats are compared as whole
files. We make no claim about semantic comparison of PDF, DOCX or images.

**Tamper-evident audit log.** Every state change and its audit record are
written in one SQLite transaction. A record holds a sequence number, a random
event ID, the event type, the file and version, a timestamp, minimal details,
and the previous record's hash. For version events the details are the object
ID, SHA-256 digest, size and restore source, which binds the reference
metadata into the log. The record is serialised canonically (sorted keys, no
whitespace, ASCII escapes, integers only, in the spirit of RFC 8785 [22]).
`record_hash = SHA-256(c)` and `tag = HMAC-SHA-256(K_audit, c)` [19, 20],
where *c* is the canonical form. Verification rejects stored details that are
not byte-identical to their canonical form. `K_audit` is kept outside the
database. Writes take the database write lock before reading the log head, so
concurrent writers cannot fork the chain.

**Independent checkpoints.** After each committed write, once at least *I*
records are unanchored (default *I* = 1), the framework appends a checkpoint
(number, covered sequence number, covered record hash, time, previous
checkpoint hash) to a separate append-only file, authenticated with a second
key `K_cp`. A log shorter than a checkpoint reveals truncation or rollback. A
covered record whose hash changed reveals a rewritten history, even one
re-signed with a stolen `K_audit`.

**Layered system check.** The check runs four layers and reports them
separately. (1) File: re-hash every live version against its database
digest. (2) Audit log: sequence, links, hashes and tags. (3) Metadata:
rebuild the expected files and versions from individually authentic records
and compare them with the database. (4) Checkpoints: the checkpoints' own
integrity, then the log against them. This separation lets an operator tell
a damaged file from a damaged history.

## V. Threat Model

**Assets:** file contents, reference metadata, the operation history, two
keys, and the checkpoints. **Attackers** are cumulative. A1 writes the object
store. A2 also writes the database (and can restore old copies). A3 also
rewrites the audit log, recomputing hashes without `K_audit`. A4 also holds
`K_audit`. C has A3's capabilities plus write access, but not the key, to the
checkpoint store. A5 holds every key and writes every store. Attackers know
all formats. **Assumptions:** SHA-256 and HMAC-SHA-256 are secure. The host
runs the code correctly while operations happen. The checkpoint store is
append-only (write-once) and `K_cp` is out of the attacker's reach; in
deployment that means WORM storage [24] or another party. On the
single-machine prototype this separation is simulated. **Out of scope:**
confidentiality, availability, a compromised host forging *future* records,
and public verifiability. The full threat model, with the expected detection
matrix, is in `docs/threat_model.md`.

## VI. Implementation

The prototype is written in Python 3 with Flask, SQLite and Bootstrap. It uses
only `hashlib`, `hmac`, `sqlite3` and `difflib` from the standard library for
the security and comparison logic. It provides a web interface (files,
versions, comparison, system check, audit log, checkpoints, security events,
experiment results), a command-line check suitable for scheduling, and
explicit migration of older databases. Data created before the audit log
existed is flagged as unaudited until an operator imports it. Security
controls include generated identifiers, upload size limits, parameterised
SQL, CSRF tokens, HTML auto-escaping, constant-time tag comparison, and
refusing to start if a key is missing while records it protects exist. The
test suite (199 tests) covers each attack in the threat model.

## VII. Experimental Setup

**Platform.** All results come from one run (`python -m experiments.run_all`,
12.7 minutes) at git commit `6b2f22e` with no uncommitted code changes. The
machine ran Windows 11 on an AMD64 processor with 12 logical CPUs and 15.3 GiB
RAM, with Python 3.14.7 and SQLite 3.50.4 on a local SSD. Raw samples,
summary tables and `environment.json` are in `experiments/results/`.

**Variants.** B0 checks objects against the database digests only (the
baseline). V1 adds the hash chain and the metadata cross-check but ignores
HMAC tags. V2 adds tag verification. V3 adds checkpoints (the full
framework). All four share one implementation, with layers switched by flags.
For performance, B0 is a standalone hash-only system that uses the same object
store, hashing routine and SQLite settings, with no versions, log or
checkpoints. Its updates overwrite.

**Detection workload.** Each trial builds a fresh, seeded system: 4 files with
3 versions each (40-line text, or 2,000-byte binary). Each file has a 50%
chance of a restore and a 50% chance of an authorised deletion, and all
versions are verified. This yields 38–51 audit records per system (median
45). The final verify-all batch alone writes 9–15 records. Each of the 24
attacks ran in 30 trials on text workloads, and the five storage-level
attacks also on binary workloads (870 attack trials). Targets were chosen by
a PRNG seeded per attack and trial. 30 clean systems of each workload measured
false positives. The checkpoint interval was 1, and a separate sweep varied
it from 1 to 50 for four checkpoint-dependent attacks.

**Performance.** Median wall-clock time (`perf_counter_ns`) over 30
repetitions after two discarded warm-ups. Sizes ranged from 1 KiB to 32 MiB.
Version scaling covered 1–50 versions of 64 KiB, history verification
100–50,000 records with one checkpoint per 10 records, and event recording 300
repetitions per checkpoint policy. Storage was measured as database pages and
file sizes. Memory was the peak Python heap (tracemalloc).

## VIII. Results

### A. Detection effectiveness (H1, H2)

![Detection matrix](../experiments/results/figures/detection_matrix.png)

*Fig. 2. Detection rate (%) per attack and variant (text workload, 30 trials
each).*

**TABLE I. Detection by attacker capability (all workloads)**

| Capability | B0 | V1 | V2 | V3 |
|---|---|---|---|---|
| A1 storage only | 100.0% (240/240) | 100.0% (240/240) | 100.0% (240/240) | 100.0% (240/240) |
| A2 + database | 0.0% (0/150) | 80.0% (120/150) | 80.0% (120/150) | 100.0% (150/150) |
| A3 + log rewrite, no key | 0.0% (0/300) | 45.3% (136/300) | 90.0% (270/300) | 100.0% (300/300) |
| A4 + audit key | 0.0% (0/60) | 33.3% (20/60) | 33.3% (20/60) | 100.0% (60/60) |
| C + checkpoint-store write | 0.0% (0/90) | 31.1% (28/90) | 31.1% (28/90) | 64.4% (58/90) |
| A5 every key and store | 0.0% (0/30) | 0.0% (0/30) | 0.0% (0/30) | 0.0% (0/30) |
| **All attacks** | **27.6% (240/870)** | **62.5% (544/870)** | **77.9% (678/870)** | **92.9% (808/870)** |
| **Within V3's threat model** | | | | **100.0% (780/780)** |

The baseline detected every storage-level attack, including same-size bit
flips and swapped objects, in both text and binary workloads. It detected
nothing else. Replacing an object *and* its reference digest, hiding a
deletion behind a forged "deleted" mark, or injecting a version row all
passed B0 and were caught by V1's metadata cross-check in 30/30 trials each.
Rewriting the log with recomputed hashes defeated V1 (0/30 for edited,
appended and reordered records, and for digest substitution with an edited
record). V2 caught it in every trial. Truncating the newest records, rolling
back the database and object store to an older snapshot, and rewriting
history with the stolen audit key each passed V1 and V2 (0/30) and were caught
by V3's checkpoints in 30/30 trials.

Partial rates for V1 and V2 occur when an attack happens to remove or reorder
a state-changing record: the metadata cross-check then sees an unaudited
version, file or deletion. For example, V1 detected 53.3% of chain-recomputed
record deletions and V1 and V2 each detected 66.7% of record erasures with
the stolen key.

**H1 is supported.** V3 detected 780 of 780 trials at levels A1–A4, and B0
detected only the 240 A1 trials. **H2 is supported at the level of the whole
catalogue.** Detection rose from 27.6% to 62.5%, 77.9% and 92.9%, and in the
raw data the detected sets are nested: no trial caught by a weaker variant
was missed by a stronger one. At the level of single capability classes the
increase is not strict. V2 adds nothing over V1 for A2 and A4, because the
attacks V1 misses there (rollback, re-signing with the stolen key) need
checkpoints rather than tags.

**Expected failures.** Two attack classes went undetected by every variant,
as the threat model predicts. The first is a rollback combined with deletion
of the checkpoints written after the snapshot (0/30). The second is a full
rewrite of the log and checkpoints with every key (0/30). Deleting the newest
checkpoints together with the matching log tail was detected in 28/30 trials,
but only through the metadata cross-check, which noticed versions without
creation records. It is not a protection the checkpoints provide.

### B. False positives (H3)

None of the four variants reported a finding on any of the 60 clean systems
(30 text, 30 binary), each produced by a workload with uploads, updates,
restores, authorised deletions and verifications: 0/60 per variant. **H3 is
supported for this workload.** With zero events in 60 trials, the rule of
three bounds the false-positive rate per variant below about 5% at 95%
confidence. Larger samples would tighten this bound.

### C. Checkpoint interval

![Interval sweep](../experiments/results/figures/interval_sweep.png)

*Fig. 3. V3 detection versus checkpoint interval (30 trials per point).*

With an interval of 1–10 records, V3 detected all four checkpoint-dependent
attacks in 30/30 trials. At 20, truncation detection fell to 83.3% (25/30),
digest substitution and record erasure with the stolen key to 96.7% each, and
rollback stayed at 100%. At 50, truncation, rollback and digest substitution
fell to 6.7% (2/30), and record erasure to 50.0% (15/30), which is partly
caught by the metadata cross-check. These figures depend on the workload. The
logs held only 38–51 records, and the final verification batch wrote 9–15
records in one transaction, so an interval of 10 or less always produced a
checkpoint at the head, while 50 often produced none. In general, any
interval *I* leaves up to *I* − 1 newest records unprotected against
truncation and rollback.

### D. Latency and overhead (H4)

![Operation latency](../experiments/results/figures/operation_latency.png)

*Fig. 4. Median latency of upload, update and verification (log scales;
bands show the interquartile range).*

**TABLE II. Median latency, baseline vs. framework**

| Operation | 1 KiB | 1 MiB | 8 MiB | 32 MiB |
|---|---|---|---|---|
| Upload B0 / V3 (ms) | 3.15 / 14.33 | 4.42 / 15.27 | 15.17 / 27.59 | 44.12 / 58.25 |
| Update B0 / V3 (ms) | 3.23 / 15.92 | 4.73 / 14.59 | 15.67 / 27.54 | 48.16 / 62.83 |
| Verify B0 / V3 (ms) | 2.14 / 14.69 | 2.88 / 15.70 | 8.76 / 21.06 | 29.30 / 41.41 |
| Ratio V3/B0 (upload, update, verify) | 4.55, 4.93, 6.85 | 3.46, 3.08, 5.45 | 1.82, 1.76, 2.40 | 1.32, 1.30, 1.41 |

Across all sizes from 1 KiB to 32 MiB, the added median latency stayed
between 9.9 and 14.7 ms for every operation (Fig. 4). The relative overhead
therefore fell from 4.5–6.9× for small files to 1.3–1.4× at 32 MiB. The bare
SHA-256 re-hash of 32 MiB took 27.3 ms. Verifying a file with 50 stored
versions of 64 KiB took 27.3 ms, against 14.8 ms for one version. **H4 is
supported:** the added latency was flat in file size within the measured
range.

![Event recording](../experiments/results/figures/append_overhead.png)

*Fig. 5. Median cost of recording one event, by checkpoint policy.*

The event-recording experiment (Fig. 5) shows where the constant comes from.
A plain verification row cost 1.88 ms and an audit record (hash chain + HMAC)
1.99 ms, so the log itself added about 0.1 ms. Writing a durable checkpoint
after every write raised this to 11.75 ms, almost all of it spent on the
synchronous checkpoint write. With one checkpoint per 10 or 100 records, the
median fell to 2.62 and 2.46 ms. The tail remained long (p95 13.8 ms at
interval 10), because every tenth operation pays for the checkpoint.

![History verification](../experiments/results/figures/chain_scaling.png)

*Fig. 6. Audit-history verification time vs. log size (log scales).*

History verification grew linearly with the number of records (Fig. 6). For
50,000 records, checking the hash chain alone took 722 ms, adding the HMAC
took 884 ms (+22%), checking 5,000 checkpoints took 332 ms, and the full
history check took 2.16 s. The full check is about 43 µs per record, because
it authenticates records again while rebuilding the expected metadata.

### E. Storage and memory

Each audit record occupied 467 bytes of database space on average (353
bytes of field content), and each checkpoint 392 bytes. Including audit
records and checkpoints, the framework's metadata came to 3,075 bytes per
stored file, compared with 389 bytes for the baseline (one upload and one
verification each, checkpoint interval 1). Because versions are full copies,
10 versions of a file occupy 10.0× its size. The peak Python heap stayed
small: 386 KiB to verify a 32 MiB file (streamed), 7.6 KiB for the chain
check of 10,000 records, 178 KiB for the full history check, 2.1 MiB for a
32 MiB upload (1 MiB copy buffer) and 4.1 MiB to compare two 512 KiB texts.

### F. Change detection

For UTF-8 text with 1% of lines changed, a comparison took a median of
0.43 ms at 16 KiB and 24.0 ms at 448 KiB. In the worst case, with every line
changed, it took 231 ms at 448 KiB. A diff is only attempted when both
versions are at most 512 KiB.

## IX. Discussion

**What each mechanism buys.** The ablation separates three questions that
are easy to conflate. Content hashing (B0) answers "did these bytes change?"
and nothing else. Binding reference metadata into a log (V1) answers "do the
reference values still match what was recorded?", which is the gap in both
hash-only checkers and the provenance scheme of [1]. A hash chain without a
key, however, protects only against attackers who do not bother to recompute
it. HMAC authentication (V2) makes recomputation useless without the key, and
independent checkpoints (V3) are the only mechanism here that sees *missing*
history: truncation, rollback, or a history consistently re-signed by someone
holding the audit key. In the results, every class of attack that a weaker
variant misses and a stronger one catches matches this reasoning.

**Comparison with the base paper.** Imran et al. [1] report no detection
rates, so a numerical comparison is not possible, and we could not run their
Eucalyptus-based system. Qualitatively, their scheme compares provenance
attributes with item metadata and keeps the provenance, without
authentication, next to the data. In our reading, which we did not test on
their system, a content change that preserves the recorded attributes (for
example a same-size edit) is therefore outside what it is designed to detect. Our B0 and
V1 rows show what content binding and an integrity-protected history add
under the same kind of storage-level and metadata-level tampering. Fine-grained
change reporting, which [1] names as future work, is provided for text.

**The real cost is durability, not cryptography.** HMAC added about 22% to
chain verification and about 0.1 ms to recording an event. The
dominant cost was synchronously writing a checkpoint after every operation.
This exposes a clear trade-off. Interval 1 gives the strongest truncation and
rollback protection for about 10 ms per write, while larger intervals cut the
cost to close to that of the log alone and leave up to *I* − 1 recent records
unanchored. A deployment can tune *I*, or batch checkpoints in time, as
CloudTrail's hourly digests do [23], according to how much recent history it
can afford to lose undetected.

**Lightweight in what sense.** Verification memory stayed under 0.4 MiB for
32 MiB files and the history check scaled linearly, at about 0.43 s per
10,000 records. The metadata overhead per file is roughly eight times the
baseline's but still about 3 KB. Versioning by full copies is the largest
storage cost and the most obvious place for improvement (deduplication or
delta encoding).

**Where the guarantees end.** The undetected cases are not implementation
defects. They follow from the trust model. If the checkpoint store accepts
deletions, an attacker can make a consistent past state look current. If the
attacker holds every key and every store, no internal check can detect
anything. The practical lesson is that the checkpoint store must be placed
where deletion is impossible for the attacker, such as compliance-mode object
lock [24], another party, or a public transparency log [18]. On a single
machine this cannot be achieved, and our results for checkpoint-dependent
attacks hold only under that assumption.

## X. Limitations and Threats to Validity

- **Simulated trust separation.** The checkpoint store and keys are separate
  files on the same machine and account. Every detection that relies on
  checkpoints (rollback, truncation, stolen audit key) assumes that a
  deployment places them in another trust domain.
- **Undetectable by construction.** An attacker who can delete from the
  checkpoint store, or who holds every key and every store, can present a
  complete, authentic-looking past. Our experiments confirm this (Section
  VIII), and no scheme can avoid it without an anchor the attacker cannot
  change.
- **Primitive choices.** One static HMAC key gives neither forward security
  [2, 3, 5] nor public verifiability [5, 6]. A compromised host can append
  convincing future records.
- **Storage and comparison.** Versions are full copies. Comparison covers
  UTF-8 text only.
- **Evaluation scope.** One machine with local storage, warm caches, and
  synthetic workloads and attacks written by the system's authors. Detection
  rates describe our attack catalogue, not real-world prevalence.
  Measurements on cloud object storage, where network latency would
  dominate, were not performed.
- **Literature search.** One targeted search per topic, not a systematic
  review. Closer prior work may exist.

## XI. Conclusion and Future Work

We extended provenance-based cloud integrity checking with content-bound
SHA-256 verification, append-only versioning with fine-grained text change
reports, an HMAC-authenticated hash-chained audit log that carries each
version's reference metadata, and independent checkpoints. All of these are
established mechanisms. The contribution is their integration into a layered
check that separates file, metadata, history and checkpoint failures, and a
reproducible ablation that quantifies what each adds. Under a
capability-graded threat model, the hash-only baseline caught 27.6% of 870
attack trials (only storage-level ones) and the full framework caught 92.9%,
including 100% of the attacks within its assumptions, with no false
positives on 60 clean systems. The added latency was a roughly constant
10–15 ms per operation, dominated by writing a durable checkpoint on every
operation; with one checkpoint per 10 records, recording an event costs about
0.7 ms more than a plain database row (2.62 ms against 1.88 ms, medians). Two attack
classes remain undetectable by design, which shows that the strength of the
whole scheme rests on the checkpoint store being write-once.

**Future work:**
- Place checkpoints in compliance-mode object storage or an external
  transparency log, and measure the network cost.
- Use forward-secure or signature-based authentication for public
  verifiability and resistance to key leaks [5, 6].
- Add deduplicated or delta-encoded version storage.
- Add format-aware change detection for structured documents, with its own
  evaluation.
- Use sampling-based remote verification [12, 13] for very large stores.
- Evaluate on a real cloud deployment with independent red-team attacks.

## References

[1] M. Imran, H. Hlavacs, I. U. Haq, B. Jan, F. A. Khan, and A. Ahmad, "Provenance based data integrity checking and verification in cloud environments," *PLOS ONE*, vol. 12, no. 5, e0177576, 2017, doi:10.1371/journal.pone.0177576.

[2] M. Bellare and B. Yee, "Forward integrity for secure audit logs," Tech. Rep., Dept. of Computer Science and Engineering, Univ. of California, San Diego, 1997.

[3] B. Schneier and J. Kelsey, "Secure audit logs to support computer forensics," *ACM Trans. Inf. Syst. Secur.*, vol. 2, no. 2, pp. 159–176, May 1999, doi:10.1145/317087.317089.

[4] R. T. Snodgrass, S. S. Yao, and C. Collberg, "Tamper detection in audit logs," in *Proc. 30th Int. Conf. Very Large Data Bases (VLDB)*, 2004, pp. 504–515.

[5] D. Ma and G. Tsudik, "A new approach to secure logging," *ACM Trans. Storage*, vol. 5, no. 1, art. 2, 2009, doi:10.1145/1502777.1502779.

[6] S. A. Crosby and D. S. Wallach, "Efficient data structures for tamper-evident logging," in *Proc. 18th USENIX Security Symp.*, 2009, pp. 317–334.

[7] R. Hasan, R. Sion, and M. Winslett, "The case of the fake Picasso: Preventing history forgery with secure provenance," in *Proc. 7th USENIX Conf. File and Storage Technologies (FAST)*, 2009, pp. 1–14.

[8] K.-K. Muniswamy-Reddy, D. A. Holland, U. Braun, and M. Seltzer, "Provenance-aware storage systems," in *Proc. USENIX Annual Technical Conf.*, 2006, pp. 43–56.

[9] T. Pasquier, X. Han, M. Goldstein, T. Moyer, D. Eyers, M. Seltzer, and J. Bacon, "Practical whole-system provenance capture," in *Proc. ACM Symp. Cloud Computing (SoCC)*, 2017, doi:10.1145/3127479.3129249.

[10] X. Liang, S. Shetty, D. Tosh, C. Kamhoua, K. Kwiat, and L. Njilla, "ProvChain: A blockchain-based data provenance architecture in cloud environment with enhanced privacy and availability," in *Proc. 17th IEEE/ACM CCGRID*, 2017, pp. 468–477, doi:10.1109/CCGRID.2017.8.

[11] S. Zawoad, A. K. Dutta, and R. Hasan, "SecLaaS: Secure logging-as-a-service for cloud forensics," in *Proc. 8th ACM ASIA CCS*, 2013, doi:10.1145/2484313.2484342.

[12] G. Ateniese, R. Burns, R. Curtmola, J. Herring, L. Kissner, Z. Peterson, and D. Song, "Provable data possession at untrusted stores," in *Proc. 14th ACM CCS*, 2007, pp. 598–610, doi:10.1145/1315245.1315318.

[13] A. Juels and B. S. Kaliski Jr., "PORs: Proofs of retrievability for large files," in *Proc. 14th ACM CCS*, 2007, pp. 584–597.

[14] C. Erway, A. Küpçü, C. Papamanthou, and R. Tamassia, "Dynamic provable data possession," in *Proc. 16th ACM CCS*, 2009, pp. 213–222.

[15] C. Wang, Q. Wang, K. Ren, and W. Lou, "Privacy-preserving public auditing for data storage security in cloud computing," in *Proc. IEEE INFOCOM*, 2010, pp. 1–9.

[16] G. H. Kim and E. H. Spafford, "The design and implementation of Tripwire: A file system integrity checker," Purdue Univ., Tech. Rep. CSD-TR-93-071, 1993.

[17] S. Haber and W. S. Stornetta, "How to time-stamp a digital document," *J. Cryptology*, vol. 3, no. 2, pp. 99–111, 1991, doi:10.1007/BF00196791.

[18] B. Laurie, A. Langley, and E. Kasper, "Certificate Transparency," RFC 6962, IETF, Jun. 2013.

[19] H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-hashing for message authentication," RFC 2104, IETF, Feb. 1997.

[20] NIST, "The keyed-hash message authentication code (HMAC)," FIPS PUB 198-1, Jul. 2008.

[21] NIST, "Secure hash standard (SHS)," FIPS PUB 180-4, Aug. 2015, doi:10.6028/NIST.FIPS.180-4.

[22] A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," RFC 8785, Jun. 2020.

[23] Amazon Web Services, "Validating CloudTrail log file integrity," *AWS CloudTrail User Guide*, accessed Oct. 2026.

[24] Amazon Web Services, "Locking objects with Object Lock," *Amazon S3 User Guide*, accessed Oct. 2026.

[25] Python Software Foundation, "difflib — Helpers for computing deltas," *Python 3 Documentation*, accessed Oct. 2026.
