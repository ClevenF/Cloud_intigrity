# Security argument per layer (journal item J5)

This document states what each verification layer guarantees, under which
assumptions of [threat_model.md](threat_model.md), as propositions with proof
sketches. The sketches are informal: they reduce each claim to the standard
properties of SHA-256 and HMAC-SHA-256 and to the stated storage assumptions.
They are not machine-checked. Each proposition names the tests and
experiments that exercise it; those show the implementation behaves as
claimed for the simulated attacks, not that no other attack exists.

## Notation

* The application writes audit records r_1, r_2, … . Record r_i has sequence
  number i, contents e_i (event type, file, version, time, details) and the
  link h_{i-1}. Its hash is h_i = H(enc(r_i)) and its tag t_i = MAC(K_a, enc(r_i)),
  where enc is the canonical serialisation (app/audit.py), H is SHA-256,
  h_0 is 64 zeros and K_a is the audit key.
* A checkpoint c_j covers log position s_j: it holds (j, s_j, h_{s_j}, time,
  hash of c_{j-1}) and a tag under the checkpoint key K_cp.
* For each version v the database holds a reference R_v = (object ID, digest,
  size, restored-from, deleted?), and the object store holds the bytes O_v.
* Adv_H is the probability of finding a SHA-256 collision or second
  preimage; Adv_MAC is the probability of forging an HMAC-SHA-256 tag on a
  new message without the key. Both are assumed negligible (assumption 1).
* "Genuine" means written by the application (assumption 2).

Every proposition holds except with probability bounded by a small multiple
of Adv_H + Adv_MAC per record checked; this qualifier is omitted below.

## P1. File layer (all variants)

**Claim.** If the stored bytes of a live version differ from the bytes the
application stored, and the reference digest d_v in the database is still
genuine, verification reports MODIFIED or MISSING.

**Sketch.** The application stored d_v = H(O_v). Any O'_v ≠ O_v with
H(O'_v) = d_v is a second preimage. Deleting the object is reported as
MISSING directly. ∎

**Limit.** Nothing in this layer protects d_v itself: an attacker with
database access (A2) replaces O_v and d_v together. This is the base paper's
gap that the following layers close.

**Evidence.** All A1 attacks are detected by every variant (Table I of the
conference paper; tests/test_attacks.py).

## P2. Metadata binding (V1 and above)

**Claim.** Let E be the state of files and versions obtained by replaying the
records that pass the per-record check. If the database rows differ from E,
verification reports UNAUDITED_*, *_REMOVED, REFERENCE_MISMATCH,
UNAUDITED_DELETION or DELETION_REVERSED.

**Sketch.** The comparison in app/checks.py is exhaustive over files and
versions in either set and over every field of R_v. ∎

**Strength depends on the per-record check.** In V1 a record passes if its
hash matches its contents, which anyone can recompute, so an attacker who
rewrites records (A3) can make E match altered rows. P3 removes this.

## P3. Authenticated chain (V2 and above)

**Assumption.** K_a is secret (A1–A3), and the application never writes two
different records with the same sequence number. The latter holds while the
database is not rolled back: appends are serialised by BEGIN IMMEDIATE and
seq is the primary key (P7).

**Claim.** If the chain check passes on a log L' = (r'_1 … r'_n'), then L' is
a prefix of the genuine log: r'_i = r_i for all i ≤ n'.

**Sketch.** Every r'_i has a valid tag, so by MAC unforgeability it equals a
record the application tagged. The application tagged exactly one record per
sequence number, and the sequence number is inside enc, so r'_i is the
genuine r_i. The check also requires n' consecutive numbers starting at 1, so
no record is missing, duplicated or reordered inside L'. ∎

**Consequence.** Under A3 the only undetectable change to the log is removing
its newest records (truncation). Combined with P2, any change to file
metadata that is not explained by a genuine record is detected, unless the
records that explain the *current genuine state* were truncated (a deletion
or new version whose record is cut off, and whose effect the attacker also
undoes in the database).

**Evidence.** V2 detects every A3 attack except truncate_tail; the measured
partial V1/V2 rates come from truncations and erasures that happened to remove
a state-changing record (P2 then notices).

## P4. Checkpoints (V3)

**Assumptions.** P3's, plus: the checkpoint store is append-only towards the
attacker and K_cp is secret (assumption 3). Let s* be the largest position
covered by an accepted checkpoint.

**Claim (a), log contents.** If verification passes, records 1 … s* of the
presented log are the genuine records, even if the attacker holds K_a (A4).

**Sketch.** The accepted checkpoints are genuine (tags under K_cp) and
complete up to the latest one (append-only store, numbering and links). The
presented record at s* must have hash h_{s*}. Since h_i covers h_{i-1}, equal
hashes at s* imply, by collision resistance, equal records at every
position ≤ s*. This needs no secrecy of K_a. ∎

**Claim (b), truncation and rollback.** If the presented log is shorter than
s*, verification reports LOG_TRUNCATED. A rollback of database and object
store to a state whose log ends at m < s* is therefore detected; a rollback
to m ≥ s* is not.

**Consequence.** With interval I, at most the records written since the last
checkpoint (fewer than I under steady load) are unprotected against
truncation, rollback or rewriting with K_a. The interval sweep (Fig. 2 of the
conference paper) shows this window: detection stays at 100% up to I = 10 for
the four checkpoint-dependent attacks and falls once the attacked records lie
beyond s*.

**Limit.** If the attacker can delete checkpoints (C) or holds K_cp as well
(A5), s* is under the attacker's control and the claims fail; the two
undetected attack classes in Table I are exactly these.

## P5. Immutable checkpoint store (V3A)

**Assumption.** The checkpoints are read from a store no attacker can
modify, such as a contract on a blockchain with honest-majority consensus,
WORM object storage or a transparency log.

**Claim.** P4 holds against every attacker in the catalogue, including A5,
and an attacker who only modifies the checkpoint store has no effect.

**Sketch.** P4's argument uses the checkpoint key only to establish that the
accepted checkpoints are genuine and complete. An immutable store provides
both directly (on chain: the contract accepts only the owner's transactions
and enforces increasing positions, as measured in
experiments/anchoring_cost.py, where stale and foreign checkpoints were
refused). ∎

**Evidence.** V3A detected 840/840 possible attacks; the base-paper emulation
BA, which anchors per-version digests but no history, detected 510/510 attacks
on files or digests and 0/360 on the history.

## P6. Incremental verification (V3I)

**Assumption.** The verifier state σ = (s, h_s, last accepted checkpoint,
expected state E_s) comes from a passing check and is kept where the attacker
cannot change it (with the checkpoint store and K_cp).

**Claim.** If the incremental check from σ passes, then (i) the database rows
equal E_s updated with the genuine records after s; (ii) the records after s
genuinely extend r_s; (iii) the number of records up to s is unchanged; and
(iv) no checkpoint at or before the last accepted one was removed or replaced.

**Sketch.** (i) E_s is held by the verifier, so edits to old records cannot
change it, and the new records pass P3/P4's checks. (ii) The first new record
must link to h_s, which the verifier holds. (iii) and (iv) are direct checks.
Because σ is outside the attacker's reach, it acts as an anchor of its own:
this is why V3I also detects the rollback with trimmed checkpoints and the
all-keys rewrite that V3 misses. ∎

**What it does not claim.** Rows of verified history can be edited in place
without changing their stored hash, their position or any state. Such an
edit changes no file, no reference and no checkpointed hash, but it falsifies
the stored history that a later auditor reads. The incremental check
re-verifies k random old records; if m of s records were edited, it
misses them with probability (1 - m/s)^k per check, and repeated checks drive
this down. A periodic full check closes the gap.

**Evidence.** tests/test_incremental.py; experiments/scale.py (detection
part): V3I misses exactly the in-place edit, the in-place swap and an altered
old checkpoint, and full re-verification finds the two record edits.

## P7. Concurrent writers

**Claim.** Concurrent writers, in threads or processes, cannot fork the chain
or append checkpoints out of order.

**Sketch.** Each operation runs in one BEGIN IMMEDIATE transaction, which
takes the database write lock before the log head is read; a second writer
waits until the first commits and then reads the new head. seq is the
primary key, so two rows with the same position cannot be committed even if
the locking were wrong. Checkpointing reads the head and appends while
holding the same lock and a per-file lock, so checkpoint positions increase
with the file order. ∎

**Evidence.** tests/test_keys_cli.py (threads); experiments/concurrency.py
(processes): with BEGIN IMMEDIATE no operation failed and the log matched the
successful operations in every run. The negative control with deferred
locking lost operations to "database is locked" errors but still never
forked the chain, because of the primary key.

## Summary

| Layer | Guarantees | Assumes | Fails when |
|---|---|---|---|
| File (P1) | stored bytes = referenced digest | digest genuine | database writable (A2) |
| Metadata (P2) | database rows = replayed audited state | records genuine (P3) | records forgeable (V1 under A3) |
| Chain + HMAC (P3) | presented log is a genuine prefix | K_a secret, no rollback | truncation; K_a stolen (A4) |
| Checkpoints (P4) | genuine log up to s*; no truncation/rollback below s* | append-only store, K_cp secret | checkpoints deletable (C) or all keys (A5) |
| Immutable store (P5) | P4 for every attacker | external immutable store | — (within the catalogue) |
| Incremental (P6) | state and new history consistent with σ | σ kept out of reach | in-place edits of old rows (sampling/full check) |
| Concurrency (P7) | no fork, ordered checkpoints | single SQLite database | — |
