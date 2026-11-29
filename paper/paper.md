# A Lightweight Tamper-Evident Framework for Cloud Data Integrity Verification and Violation Tracking

*Readable copy generated from `paper/ieee/main.tex` by `paper/tex_to_md.py`. Edit the LaTeX, then regenerate. Base paper: [1].*

**Authors:** [Author Name], [Guide Name] — [Department], [Institution]

## Abstract

Blockchain-anchored integrity verification for cloud storage, as in the
privacy-preserving framework of Ahmed et al. (2026), registers one SHA-256
digest per file in a smart contract and later compares it with a fresh
digest. This detects content changes, but it anchors only the state at
registration, records no history of later changes, and costs a blockchain
transaction per file. We present a lightweight framework for the integrity
side of this problem. It combines SHA-256 content verification, append-only
versions with line- and word-level change reports, an HMAC-authenticated
hash-chained audit log that binds every version's reference digest, and
independent authenticated checkpoints of the log head. The mechanisms are
established; our contribution is their integration into a layered check that
reports file, metadata, history and checkpoint violations separately, and an
ablation evaluation under a capability-graded threat model with 24 simulated
attacks. Over 870 attack trials, a hash-only baseline detected 27.6% (all of
them storage-only attacks) and the full framework 92.9%, including 100% of
the attacks inside its threat model, with no false positives on 60 clean
systems. An emulation of the base paper's anchored digests detected every
attack on file contents or reference digests, even with every key stolen, but
none of the 360 trials that tampered only with the history; with an immutable
checkpoint store, our framework detected all 840 attacks that remained
possible. The framework added 10–14 ms per operation, 1.2–1.4× the
baseline at 32 MiB, mostly for writing a checkpoint after every operation;
one checkpoint per 10 records reduces the cost of recording an event from
16.7 to 4.5 ms.

**Keywords:** 
cloud storage, data integrity, tamper-evident logging, audit trail, hash chain, HMAC, checkpoints, blockchain anchoring

## I. Introduction

Organisations keep business records in cloud object stores run by third
parties. The data owner needs to know whether each stored file is still what
was uploaded and, if not, what changed and when. Hashing a file at upload and
comparing later answers this only while the reference digests
are trustworthy: an attacker who can write both the objects and the metadata
database can replace a file and its digest together.

Ahmed et al. [1] address this by moving the reference out of the
provider's reach. Their framework encrypts files with AES-256 and
HMAC-SHA-256, protects keys with ECIES, encrypts keywords with Paillier, and
registers h_C=SHA-256(C) of each ciphertext in an Ethereum
smart contract; verification recomputes h_C and compares. Registration is a
one-time operation per file that took 287.5 ms on a local Ganache network
and 15.3 s on the Sepolia testnet. Their adversary is honest-but-curious,
and they report 100% detection over 500 integrity challenges.

Reading their design for the integrity question alone, we see four gaps.
(i) Only the state at registration is anchored; no mechanism is described
for legitimate updates, versions or restores. (ii) Changes to content are not
recorded, so tampering with the *history* (deleted, reordered or
truncated events, rollback to an older consistent state) is out of scope.
(iii) A mismatch reports *that* a file changed, not *what* changed.
(iv) Detection is not evaluated against attackers of increasing capability,
and no false-positive rate is reported.

This paper asks how far these gaps can be closed with well-understood,
lightweight mechanisms, and what each costs. Our contributions are:

1. A framework that binds every version's SHA-256 digest into an
HMAC-authenticated hash chain and anchors the chain head in an independent
checkpoint store, with digest-checked restore and text change reports
(Sections IV–V).
2. A capability-graded threat model with 24 simulated attacks, including
three designed to succeed (Section III).
3. A reproducible ablation that measures the detection each mechanism adds
over a hash-only baseline, false positives, the effect of the checkpoint
interval, and latency, storage and memory overhead
(Sections VI–VII).
4. A measured comparison with the base paper's integrity mechanism,
emulated in the same harness, and with our framework on an immutable
checkpoint store (Section VIII), plus an open prototype with 204
automated tests.

We do not claim new cryptography, and we do not address confidentiality,
which [1] provides; the two designs are complementary.

## II. Related Work

**Blockchain-anchored integrity.** Besides [1], ProvChain
anchors cloud provenance records in a blockchain [2]. Ahmed et
al. themselves note that blockchain-integrity work rarely models adaptive
adversaries who corrupt off-chain data [1].

**Remote integrity proofs.** Provable data possession [3]
and proofs of retrievability [4] let a client check that a server
still holds a file without downloading it. They scale to large archives but
keep no version history and do not explain what changed; our local re-hashing
complements rather than replaces them. File integrity checkers such as
Tripwire [5] compare files with stored reference digests; this is
our baseline, and its weak point is the reference database itself.

**Secure audit logs and anchors.** Bellare and Yee introduced forward
integrity for logs [6]; Schneier and Kelsey protect logs on
untrusted machines with hash chains and evolving keys [7]; Ma
and Tsudik add forward-secure, publicly verifiable
aggregation [8]; Crosby and Wallach use Merkle history
trees [9], refined in Certificate Transparency [10].
Chaining records goes back to linked time-stamping [11]. AWS
CloudTrail signs hourly digests that include the previous
digest [12].

**Provenance.** Imran et al. compare coarse-grained provenance with item
metadata and avoid cryptography altogether [13]; Hasan et al.\
prevent forgery of provenance chains [14].

**Positioning.** Relative to [1], we anchor the whole
authenticated operation history rather than one digest per file, amortise
anchoring over many records, and evaluate under graded attackers. Relative to
secure logging, we use simpler primitives (one static HMAC key, a linear
chain) and contribute an ablation of each mechanism inside a file-integrity
system. We found no such ablation in the sources we checked; our search was
targeted, not systematic.

## III. Threat Model and Research Question

**Assets:** file contents, reference metadata, the operation history,
two keys (K_audit, K_cp) and the checkpoints. **Attackers** are
cumulative. A1 writes the object store. A2 also writes the database and can
restore old copies of both. A3 also rewrites the audit log, recomputing
hashes without K_audit. A4 also holds K_audit. C has A3's capabilities
plus write (not key) access to the checkpoint store. A5 holds every key and
writes every store. Attackers know all formats.
**Assumptions:** SHA-256 [15] and
HMAC-SHA-256 [16, 17] are secure; the host executes the code
correctly while operations happen; the checkpoint store is append-only and
K_cp is out of the attacker's reach. In deployment this means WORM
storage [18], another party, or a blockchain as
in [1]; on our single-machine prototype it is simulated.
**Out of scope:** confidentiality, availability, a compromised host
forging *future* records, and public verifiability.

**RQ.** How much detection coverage do (a) binding reference metadata into
a hash-chained log, (b) authenticating it with HMAC, and (c) independent
checkpoints each add over plain SHA-256 reference digests, and at what cost?
**H1:** under A1–A4 the full framework detects every simulated attack,
while the baseline detects only A1 attacks. **H2:** each mechanism
increases coverage. **H3:** no variant reports a finding on an
unattacked system. **H4:** the added latency per operation is a
size-independent constant, and history verification grows linearly with the
number of records.

## IV. Proposed Framework

![Fig. 1](ieee/figures/architecture.png)

*Fig. 1. Architecture. Orange: storage the attacker may write. Green:
independent trust anchor, the role played by the blockchain
in [1].*

Fig. 1 shows the components.
**File integrity.** Each upload is streamed to a temporary file, hashed
with SHA-256 in the same pass, and renamed into place under a random 128-bit
object identifier. Verification re-hashes the object and reports
`INTACT`, `MODIFIED`, `MISSING` or `ERROR`.

**Versioning and change reports.** Versions are append-only: an update
creates version n+1, and restoring version k creates a new version
whose bytes are re-hashed while being copied. If the copy does not match
k's reference digest it is discarded and the refusal is logged, so tampered
content is never re-certified. An authorised deletion removes the bytes but
keeps the version's record. UTF-8 texts up to 512 KiB are compared line by
line with difflib [19], and changed lines word by word, only after
both versions pass verification.

**Tamper-evident audit log.** Every state change and its audit record are
written in one SQLite transaction. A record holds a sequence number, a random
event ID, the event type, file and version, a timestamp, minimal details, and
the previous record's hash. For version events the details are the object
ID, digest, size and restore source, which binds the reference metadata into
the log. With c the canonical serialisation (sorted keys, no whitespace,
integers only, in the spirit of RFC 8785 [20]), the record stores
SHA-256(c) and HMAC_K_audit(c). K_audit is
kept outside the database. Writers take the database write lock before
reading the log head, so concurrent writers cannot fork the chain.

**Independent checkpoints.** After a committed write, once at least I
records are unanchored (default I = 1), the framework appends a checkpoint
(number, covered sequence number and record hash, time, previous checkpoint
hash) authenticated with K_cp to a separate append-only store. A log
shorter than a checkpoint reveals truncation or rollback; a covered record
whose hash changed reveals a rewritten history, even one re-signed with a
stolen K_audit. One checkpoint anchors all records up to it, so anchoring
cost is amortised over I operations.

**Layered system check.** Four layers are checked and reported
separately: (1) file: re-hash every live version against its database digest;
(2) audit log: sequence, links, hashes and tags; (3) metadata: rebuild the
expected files and versions from individually authentic records and compare
them with the database; (4) checkpoints: their own integrity, then the log
against them. An operator can thus tell a damaged file from a damaged
history.

## V. Implementation

The prototype uses Python 3 with Flask, SQLite and only the standard
`hashlib`, `hmac`, `sqlite3` and `difflib`
modules for the security and comparison logic. It offers a web interface, a
command-line check for scheduling, and explicit migration of older
databases. Security controls include generated identifiers, upload limits,
parameterised SQL, CSRF tokens, constant-time tag comparison, and refusing to
start when a key is missing while records it protects exist. The 204 tests
cover every attack in the threat model.

## VI. Experimental Setup

**Platform.** All results come from one run of the experiment script
(16.3 min) on Windows 11, an AMD64 CPU with 12 logical cores, 15.3 GiB RAM,
Python 3.14.7 and SQLite 3.50.4 on a local SSD, at a recorded commit with no
uncommitted code changes. Trials are seeded, and the B0–V3 outcomes were
identical, trial by trial, in three full runs; absolute timings varied between runs (e.g. 2.2–3.6 s for
the full check of 50,000 records), and every conclusion below holds in all
three.

**Variants.** B0 checks objects against the database digests only (the
baseline). V1 adds the hash chain and metadata cross-check but ignores tags.
V2 adds tag verification. V3 adds checkpoints (the full framework). All share
one implementation with layers switched by flags. For performance, B0 is a
standalone hash-only system with the same object store, hashing routine and
SQLite settings and no versions, log or checkpoints. Two further variants
serve the comparison in Section VIII. *BA* emulates the
integrity mechanism of [1]: each version's digest, and each
authorised deletion, is registered in a store no attacker can modify;
verification recomputes the digest of every registered live version and
reports live versions that were never registered. This is generous
to [1], which describes one registration per file and no update.
*V3A* is V3 checked against checkpoints copied before the attack, as a
blockchain or WORM store would keep them; an attack that only alters the
checkpoint store cannot be carried out against it and is excluded from its
rates.

**Detection workload.** Each trial builds a fresh seeded system of 4 files
with 3 versions each (40-line text or 2,000-byte binary). Each file has a 50%
chance of a restore and of an authorised deletion, and all versions are
verified, giving 38–51 audit records per system. Each of the 24 attacks ran
in 30 trials on text, and the five storage-level attacks also on binary
workloads (870 trials); 30 clean systems per workload measured false
positives. A separate sweep varied I from 1 to 50.

**Performance.** Medians of 30 repetitions after two warm-ups for sizes
1 KiB–32 MiB; history verification for 100–50,000 records with one
checkpoint per 10 records; 300 repetitions per checkpoint policy for event
recording. Storage was measured in database pages and file sizes; memory as
peak Python heap.

## VII. Results

### A. Detection (H1, H2) and false positives (H3)

**TABLE I. Detection rate (%) by attacker capability and by attack target
(all workloads). BA: base-paper mechanism; V3A: V3 with an immutable
checkpoint store**

| Attacks (trials) | B0 | V1 | V2 | V3 | BA | V3A |
|---|---|---|---|---|---|---|
| A1 storage only (240) | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 |
| A2 + database (150) | 0.0 | 80.0 | 80.0 | 100.0 | 100.0 | 100.0 |
| A3 + log, no key (300) | 0.0 | 45.3 | 90.0 | 100.0 | 10.0 | 100.0 |
| A4 + audit key (60) | 0.0 | 33.3 | 33.3 | 100.0 | 50.0 | 100.0 |
| C + checkpoints (90) | 0.0 | 31.1 | 31.1 | 64.4 | 33.3 | 100.0^* |
| A5 every key (30) | 0.0 | 0.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| Files or digests (510) | 47.1 | 70.6 | 76.5 | 88.2 | 100.0 | 100.0 |
| History only (360) | 0.0 | 51.1 | 80.0 | 99.4 | 0.0 | 100.0^* |
| All attacks (870) | 27.6 | 62.5 | 77.9 | 92.9 | 58.6 | 100.0^* |
| V3 threat model (780) |  |  |  | 100.0 |  |  |

Table I summarises detection. B0 caught every storage-level
attack, including same-size bit flips and swapped objects, and nothing else.
Replacing an object *and* its reference digest, hiding a deletion behind
a forged “deleted” mark, or injecting a version row passed B0 and were
caught by V1's metadata cross-check in 30/30 trials each. Rewriting the log
with recomputed hashes defeated V1 and was caught by V2 in every trial.
Truncating the newest records, rolling the database and object store back to
an older snapshot, and re-signing history with the stolen audit key passed V1
and V2 (0/30) and were caught by V3's checkpoints (30/30). Partial V1/V2 rates
arise when an attack happens to remove a state-changing record, which the
metadata cross-check then notices.

**H1 is supported:** V3 detected all 750 trials at A1–A4 (and all 780
within its threat model, which adds altering a checkpoint without K_cp),
and B0 only the 240 A1 trials. **H2 is supported for the whole catalogue:** detection
rose from 27.6% to 62.5%, 77.9% and 92.9%, and the detected sets are
nested (no trial caught by a weaker variant was missed by a stronger one).
Per capability class the increase is not strict: V2 adds nothing over V1 at
A2 and A4, where the missed attacks need checkpoints rather than tags.

**Expected failures.** A rollback combined with deletion of the newer
checkpoints (0/30) and a full rewrite with every key (0/30) went undetected
by B0–V3, as predicted. Deleting the newest checkpoints together with
the log tail was detected in 28/30 trials, but only by the metadata
cross-check; the checkpoints do not protect against it. All three were
detected by V3A, which reads the checkpoints from a store the attacker cannot
change (Section VIII).

**False positives.** No variant reported a finding on any of the 60
clean systems (0/60 each). **H3 is supported for this workload**; by the
rule of three the false-positive rate per variant is below about 5% at 95%
confidence.

### B. Checkpoint interval

![Fig. 2](ieee/figures/interval_sweep.png)

*Fig. 2. V3 detection of the four checkpoint-dependent attacks versus the
checkpoint interval I (30 trials per point).*

With I ≤ 10, V3 detected all four checkpoint-dependent attacks in 30/30
trials (Fig. 2). At I = 20 truncation detection fell to
83.3%, and at I = 50 truncation, rollback and digest substitution fell to
6.7%. The exact values depend on the small logs in this workload (38–51
records, of which the final verification batch wrote 9–15 in one
transaction); in general, any I leaves up to I − 1 newest records
unprotected against truncation and rollback.

### C. Latency and overhead (H4)

**TABLE II. Median latency (ms), baseline B0 / framework V3**

| Operation | 1 KiB | 1 MiB | 8 MiB | 32 MiB |
|---|---|---|---|---|
| Upload | 4.73 / 18.38 | 5.78 / 18.70 | 17.37 / 29.68 | 52.38 / 63.82 |
| Update | 4.78 / 17.35 | 6.31 / 16.76 | 17.06 / 28.96 | 54.51 / 65.37 |
| Verify | 3.53 / 16.00 | 4.49 / 17.62 | 11.07 / 23.99 | 35.27 / 48.83 |
| Ratio (verify) | 4.53× | 3.93× | 2.17× | 1.38× |

Across 1 KiB–32 MiB the added median latency stayed between 10.5 and
13.7 ms for every operation (Table II), so the relative
overhead fell from 2.7–4.9× for files up to 1 MiB to 1.2–1.4×
at 32 MiB. **H4 is supported:** the added cost did not grow with file
size for any operation. The bare SHA-256 re-hash of 32 MiB took 30.4 ms.
Verifying a file with 50 stored versions of 64 KiB took 40.9 ms, against
17.5 ms for one.

The event-recording experiment shows where the constant comes from. A plain
database row cost 3.29 ms and an audit record (chain + HMAC) 3.95 ms, so the
log itself added about 0.7 ms. A durable checkpoint after every write raised
this to 16.70 ms; with one checkpoint per 10 or 100 records the median fell
to 4.54 and 4.24 ms, though every tenth operation still pays the full cost
(p95 15.1 ms at I = 10).

![Fig. 3](ieee/figures/chain_scaling.png)

*Fig. 3. Audit-history verification time versus log size (log scales).*

History verification grew linearly with the number of records
(Fig. 3). For 50,000 records the hash chain alone took
1.06 s, adding HMAC 1.47 s (+38%), checking 5,000 checkpoints 0.73 s, and
the full history check 3.56 s (about 71 µs per record; 2.2 s in the
fastest of our three runs).

### D. Storage, memory and change detection

An audit record occupied 467 bytes of database space on average and a
checkpoint 392 bytes. Including both, the framework stored 3,054 bytes of
metadata per file against 389 for the baseline. Versions are full copies, so
10 versions occupy 10× the file size. Peak Python heap stayed small:
386 KiB to verify a 32 MiB file (streamed) and 4.1 MiB to compare two
512 KiB texts. Comparing texts with 1% of lines changed took 0.90 ms at
16 KiB and 41.1 ms at 448 KiB (305 ms with every line changed).

## VIII. Comparison with the Base Paper

**TABLE III. Integrity features and reported costs: base paper [1] vs. this work**

| Aspect | Ahmed et al. [1] | This work |
|---|---|---|
| Confidentiality | AES-256 + HMAC, ECIES, Paillier keywords | none (out of scope) |
| Integrity reference | SHA-256 of ciphertext, once per file, on Ethereum | SHA-256 per version, bound into authenticated log |
| Updates, versions | not described | append-only, verified restore |
| Change report | no | line/word level (text) |
| History protection | on-chain events for registration and access control | every state change; truncation and rollback detected |
| Trust anchor | blockchain (single-node Ganache in evaluation) | write-once checkpoint store (simulated; immutable in V3A) |
| Adversary | honest-but-curious | graded A1–A5, incl. key theft |
| Detection evaluation | 100% of 500 challenges; no attack classes or false positives | 870 trials, 24 attacks, 60 clean systems, ablation, their mechanism emulated (BA) |
| Anchoring cost | 287.5 ms Ganache, 15.3 s Sepolia, 243,187 gas per file | event with checkpoint: 16.7 ms at I = 1, 4.5 ms at I = 10 (4.0 ms without) |

Table III compares the two designs from the published
description of [1]; we did not run their system, and their costs
were measured on different hardware, so the cost rows indicate orders of
magnitude only.

**Measured comparison.** The BA and V3A columns of
Table I put both integrity mechanisms through the same 870
attack trials. BA detected every attack that changed a file's contents, its
reference digest or its set of versions (510/510), including the two that
defeat V3, because its registry is out of every attacker's reach. It detected
none of the 360 attacks that altered only the history: edited, deleted,
reordered or forged audit records, truncated logs and erased events. It keeps
no history to check. This agrees with the 100% over 500 challenges reported
in [1], which are content modifications in our A1 class, and
shows what that figure does not cover. V3 detected 88.2% of the first group
and 99.4% of the second. The two designs are complementary and combine
directly: V3 checked against an immutable checkpoint store (V3A) detected all
840 attacks that remained possible, with no false positives. The external
store then holds one checkpoint per I records, which covers every record
before it, instead of one transaction per file or version, and a blockchain
contract could serve as that store. Our scheme provides no confidentiality;
it can run over the ciphertext objects of [1].

## IX. Discussion and Limitations

**What each mechanism buys.** Content hashing (B0) answers “did these
bytes change?” and nothing else. Binding reference metadata into a log (V1)
answers “do the references still match what was recorded?”, but an unkeyed
chain stops only attackers who do not recompute it. HMAC (V2) makes
recomputation useless without the key, and checkpoints (V3) are the only
mechanism here that sees *missing* history. Every class of attack that
a weaker variant misses and a stronger one catches matches this reasoning.

**The cost is durability, not cryptography.** HMAC added 22–38% to
chain verification across our three runs, and the whole log about 0.7 ms to
recording an event;
the dominant cost was synchronously writing a checkpoint. Interval I = 1
gives the strongest protection for about 13 ms per write; larger intervals approach the cost of
the log alone and leave up to I − 1 records unanchored. A deployment can
tune I, or batch checkpoints in time as CloudTrail does [12].

**Limitations.** (1) The checkpoint store and keys are separate files on
one machine; every checkpoint-based detection assumes they sit in another
trust domain. (2) An attacker who can delete checkpoints, or who holds every
key and store, can present an authentic-looking past. An immutable checkpoint
store removes this (V3A), but we emulated that store rather than deploying
one, and likewise emulated the mechanism of [1] from its
description, not their implementation. (3) One static HMAC key gives
neither forward security [6, 7, 8] nor public
verifiability [8, 9]. (4) Versions are full copies and
change reports cover UTF-8 text only. (5) The evaluation uses one machine,
local storage, and synthetic workloads and attacks written by the authors;
detection rates describe our catalogue, not real-world prevalence, and no
cloud or blockchain deployment was measured.

## X. Conclusion

We addressed the integrity side of blockchain-anchored cloud storage with a
lightweight framework that binds every version's digest into an
HMAC-authenticated hash chain anchored by independent checkpoints, with
verified restore and text change reports. Under a capability-graded threat
model, a hash-only baseline caught 27.6% of 870 attack trials and the full
framework 92.9%, including all attacks within its assumptions, with no false
positives on 60 clean systems, for a roughly constant 10–14 ms per
operation. An emulation of the base paper's anchored digests detected every
attack on file contents or digests but none on the history alone; with an
immutable checkpoint store, our framework detected every attack that remained
possible. Future work: use a blockchain or
transparency log [10] as the checkpoint store and measure its cost,
combine the framework with the encryption layer of [1],
signature-based checkpoints for public verifiability, delta-encoded versions,
and sampling-based remote verification [3, 4] for very
large stores.

## Code and Data Availability

The prototype, the 24 attacks, the experiment scripts and all raw results are
available at [repository URL].

## References

[1] H. M. A. Ahmed, S. Zubair, and M. Tawfik, "A privacy-preserving cloud storage framework with hybrid encryption, homomorphic keyword search, and blockchain-based integrity verification," *Scientific Reports*, vol. 16, art. 16697, 2026, doi:10.1038/s41598-026-48705-x.

[2] X. Liang, S. Shetty, D. Tosh, C. Kamhoua, K. Kwiat, and L. Njilla, "ProvChain: A blockchain-based data provenance architecture in cloud environment with enhanced privacy and availability," in *Proc. 17th IEEE/ACM Int. Symp. Cluster, Cloud and Grid Computing (CCGRID)*, Madrid, Spain, May 2017, pp. 468–477, doi:10.1109/CCGRID.2017.8.

[3] G. Ateniese, R. Burns, R. Curtmola, J. Herring, L. Kissner, Z. Peterson, and D. Song, "Provable data possession at untrusted stores," in *Proc. 14th ACM Conf. Computer and Communications Security (CCS)*, Alexandria, VA, 2007, pp. 598–610, doi:10.1145/1315245.1315318.

[4] A. Juels and B. S. Kaliski Jr., "PORs: Proofs of retrievability for large files," in *Proc. 14th ACM Conf. Computer and Communications Security (CCS)*, 2007, pp. 584–597.

[5] G. H. Kim and E. H. Spafford, "The design and implementation of Tripwire: A file system integrity checker," Purdue University, Tech. Rep. CSD-TR-93-071, Nov. 1993.

[6] M. Bellare and B. Yee, "Forward integrity for secure audit logs," Technical report, Dept. of Computer Science and Engineering, University of California, San Diego, 1997.

[7] B. Schneier and J. Kelsey, "Secure audit logs to support computer forensics," *ACM Trans. Inf. Syst. Secur.*, vol. 2, no. 2, pp. 159–176, May 1999, doi:10.1145/317087.317089.

[8] D. Ma and G. Tsudik, "A new approach to secure logging," *ACM Trans. Storage*, vol. 5, no. 1, art. 2, Mar. 2009, doi:10.1145/1502777.1502779.

[9] S. A. Crosby and D. S. Wallach, "Efficient data structures for tamper-evident logging," in *Proc. 18th USENIX Security Symp.*, Montreal, Canada, Aug. 2009, pp. 317–334.

[10] B. Laurie, A. Langley, and E. Kasper, "Certificate Transparency," RFC 6962, IETF, Jun. 2013 (obsoleted by RFC 9162).

[11] S. Haber and W. S. Stornetta, "How to time-stamp a digital document," *J. Cryptology*, vol. 3, no. 2, pp. 99–111, 1991, doi:10.1007/BF00196791.

[12] Amazon Web Services, "Validating CloudTrail log file integrity," *AWS CloudTrail User Guide*. Accessed Oct. 2026.

[13] M. Imran, H. Hlavacs, I. U. Haq, B. Jan, F. A. Khan, and A. Ahmad, "Provenance based data integrity checking and verification in cloud environments," *PLOS ONE*, vol. 12, no. 5, e0177576, May 2017, doi:10.1371/journal.pone.0177576.

[14] R. Hasan, R. Sion, and M. Winslett, "The case of the fake Picasso: Preventing history forgery with secure provenance," in *Proc. 7th USENIX Conf. File and Storage Technologies (FAST)*, San Francisco, CA, Feb. 2009, pp. 1–14.

[15] National Institute of Standards and Technology, "Secure hash standard (SHS)," FIPS PUB 180-4, Aug. 2015, doi:10.6028/NIST.FIPS.180-4.

[16] H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-hashing for message authentication," RFC 2104, IETF, Feb. 1997.

[17] National Institute of Standards and Technology, "The keyed-hash message authentication code (HMAC)," FIPS PUB 198-1, Jul. 2008.

[18] Amazon Web Services, "Locking objects with Object Lock," *Amazon S3 User Guide*. Accessed Oct. 2026.

[19] Python Software Foundation, "difflib — Helpers for computing deltas," *Python 3 Documentation*. Accessed Oct. 2026.

[20] A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," RFC 8785, Jun. 2020.
