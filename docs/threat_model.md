# Threat model

This document defines what the framework protects, against whom, under which
assumptions, and where it stops. The attack simulations in
`experiments/attacks.py` and the expectation matrix in `tests/test_attacks.py`
implement exactly these definitions.

A passing test suite is **not** a security proof. The tests show that the
implementation behaves as this model predicts for the simulated attacks; they
do not rule out attacks outside the model or flaws in the model itself.

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| File contents (every version) | Object store (`instance/storage/`) | The data users care about |
| Reference metadata: digest, size, object ID, deletion state of each version | SQLite `versions` table | Basis of every file-integrity decision |
| Operation history (audit log) | SQLite `audit_log` table | Evidence of who changed what, and of detected violations |
| Audit HMAC key | `instance/keys/audit_hmac.key` or env `AUDIT_HMAC_KEY` | Makes audit records unforgeable |
| Checkpoints | `instance/checkpoints/checkpoints.jsonl` | Independent anchor of the history |
| Checkpoint HMAC key | `instance/keys/checkpoint_hmac.key` or env `CHECKPOINT_HMAC_KEY` | Makes checkpoints unforgeable |

## 2. Trust boundaries

```
 ┌───────────── Application host (trusted to run the code correctly) ─────────────┐
 │  Flask app  ──  versioning / audit / checkpoint services                        │
 │      │ keys held in memory                                                      │
 └──────┼────────────────────────────────────────────────────────────────────────┘
        │ writes                         │ writes                 │ appends
        ▼                                ▼                        ▼
 [Object store]                    [SQLite database]        [Checkpoint store]
  untrusted storage                 untrusted storage        independent trust anchor
  (simulated cloud bucket)          (metadata + audit log)   (separate account / WORM / machine)
```

The object store and database model storage that an attacker may write to,
for example a compromised cloud bucket or database volume, or a malicious
storage administrator. The checkpoint store and both keys model locations
**outside** that attacker's reach.

**Prototype limitation:** on one Windows PC, all locations are directories
owned by the same user account, so this separation is **simulated**, not
enforced. A deployment must place the checkpoint store and keys in a
different trust domain (Section 6).

## 3. Attacker capabilities

Capabilities are cumulative. Each row lists what the attacker can do and the
simulated attacks that use the capability (IDs from `experiments/attacks.py`).

| Level | Capability | Simulated attacks |
|---|---|---|
| **A1** | Write access to the object store only | `modify_content`, `flip_byte`, `delete_object`, `swap_objects` |
| **A2** | A1 + write access to the database (not the keys); can restore old copies of database and store | `substitute_reference`, `hide_deletion`, `inject_version`, `rollback_snapshot` |
| **A3** | A2, and actively rewrites the audit log, recomputing hashes but without the audit key | `modify_record_*`, `delete_record_*`, `insert_record_naive`, `append_forged_record`, `reorder_records_*`, `truncate_tail`, `substitute_and_rechain` |
| **A4** | A3 + the audit HMAC key (e.g. memory of the application host disclosed) | `substitute_with_audit_key`, `erase_event_with_audit_key` |
| **C** | A3 + write access (but not the key) to the checkpoint store | `tamper_checkpoint`, `truncate_log_and_checkpoints`, `rollback_and_trim_checkpoints` |
| **A5** | Every key and write access to every store | `full_rewrite_all_keys` |

Attackers know all formats and algorithms (Kerckhoffs's principle). The
simulations use them to recompute hashes and, where the level allows, tags.

## 4. Security assumptions

1. SHA-256 is collision- and second-preimage-resistant, and HMAC-SHA-256 is a
   secure MAC with 256-bit random keys [FIPS 180-4, RFC 2104, FIPS 198-1].
2. The application code and the host running it behave correctly while
   operations are performed. A compromised host can write false records with
   valid tags (A4 and beyond).
3. For V3: the checkpoint store is **append-only (write-once)** with respect
   to the attacker, and the checkpoint key is not available to the attacker.
4. The system clock is not trusted for security. Ordering comes from
   sequence numbers and hash links, not timestamps.
5. Single process (the Flask development server is multi-threaded). Writes
   are serialised with SQLite `BEGIN IMMEDIATE`, which also serialises
   checkpointing across processes.
6. Legacy data created before the audit log existed is untrusted until an
   operator explicitly imports it (`flask --app app audit-import-legacy`).

## 5. Expected detection by variant

Variants: **B0** reference digests only (baseline); **V1** + hash chain and
metadata cross-check; **V2** + HMAC; **V3** + independent checkpoints.
Y = must detect, N = cannot detect by design, P = depends on which record is
hit (measured in the experiments). Checkpoint interval 1.

| Attack | Level | B0 | V1 | V2 | V3 | Why |
|---|---|---|---|---|---|---|
| Append / bit flip / delete / swap object | A1 | Y | Y | Y | Y | Object no longer matches its reference digest |
| Replace object **and** its digest in DB | A2 | N | Y | Y | Y | DB digest no longer matches the audited digest |
| Delete object and mark it "deleted" | A2 | N | Y | Y | Y | No authentic deletion record |
| Insert forged version row | A2 | N | Y | Y | Y | No authentic creation record |
| Roll DB and store back to a snapshot | A2 | N | N | N | Y | Snapshot is internally valid; log is behind the checkpoints |
| Edit / delete / insert / reorder audit records (naive) | A3 | N | Y | Y | Y | Hash or link mismatch |
| Truncate newest audit records | A3 | N | N | N | Y | Remaining chain is valid; only the checkpoints reveal the missing tail |
| Edit / delete / reorder records and recompute the chain | A3 | N | N/P | Y | Y | Hashes recomputed; tags cannot be |
| Append a correctly chained forged record | A3 | N | N | Y | Y | Tag invalid |
| Substitute digest + rewrite its record + recompute chain | A3 | N | N | Y | Y | Tag invalid |
| Substitute digest + re-sign log with stolen audit key | A4 | N | N | N | Y | Record hash at a checkpointed position changes |
| Erase a record + re-sign with stolen audit key | A4 | N | P | P | Y | Log no longer matches the checkpoints |
| Alter a checkpoint | C | N | N | N | Y | Checkpoint tag invalid |
| Delete newest checkpoints + matching log tail | C | N | P | P | P | Detected only if the removed records described state changes; **violates assumption 3** |
| Roll back **and** delete newer checkpoints | C | N | N | N | **N** | A complete, authentic past state; **violates assumption 3** |
| Rewrite everything with every key | A5 | N | N | N | **N** | No independent trust anchor remains |

The last two rows are expected to go undetected. If the attacker can delete
from the checkpoint store, or holds every key and every store, the system has
no trustworthy reference left to compare against, and no scheme that keeps
all its reference data inside the attacker's reach can detect this. Detection
then requires an anchor the attacker cannot change, such as WORM storage,
an external transparency log or timestamping service [17, 18], or a copy held
by a different party.

## 6. Checkpoint store options

| Option | Withstands | Does not withstand | Notes |
|---|---|---|---|
| Separate local file, same OS account (**this prototype**) | A1–A4 attackers limited to the storage locations | Anyone with the user's account (can delete lines) | Demonstration only |
| Separate file with restrictive OS ACLs / separate account | A1–A4 without that account | Administrator, compromise of that account | `icacls` on Windows; still same machine |
| Separately protected SQLite database on another host | A1–A4 on the primary host | Compromise of the checkpoint host | Needs network protocol |
| Independent checkpoint service (append-only API, own key) | A1–A4; deletion impossible through the API | Compromise of the service | Strongest practical option without cloud services |
| Cloud object storage with compliance-mode retention (e.g. S3 Object Lock [24]) | Deletion and overwrite by anyone, including the account root, during retention | Provider compromise; key theft enables forging *new* checkpoints only | Enforces assumption 3 |
| External publication (transparency log, timestamp authority, email to a third party) [17, 18] | Every attacker who does not control the external party | Collusion with the external party | Tamper evidence relies on others' copies |

Only the first option is implemented and evaluated here. The others are
analysed but **not implemented or tested**.

## 7. Residual risks and known limitations

- **Unanchored window.** Records written after the latest checkpoint can be
  truncated undetectably. The default interval is 1, so a checkpoint is
  written after every write transaction. The experiments quantify larger
  intervals (`interval_sweep`).
- **Compromised host (A4).** An attacker with the audit key can append
  forged *future* records. Checkpoints protect only the past.
- **No forward security.** One static audit key is used. Forward-secure
  schemes [2, 3, 5] would limit the damage of a key leak to records written
  after it.
- **No public verifiability.** HMAC tags can be checked only by key holders.
  Signatures [5] or Merkle-tree proofs [6, 18] would let third parties
  audit.
- **Availability is out of scope.** Tampering is *detected*, not prevented
  or repaired. A tampered version is recoverable only if an intact earlier
  version exists.
- **Confidentiality is out of scope.** Files and logs are not encrypted.
- **Verification is local and full.** Every byte is re-hashed. There are no
  probabilistic remote proofs as in PDP/POR [12, 13], and the verifier
  must be able to read the storage.
- **Single user, no authentication.** The web interface has no login. It
  must stay bound to `127.0.0.1`. Multi-user operation would require
  authentication and per-user authorisation.

## 8. Safeguards implemented

| Safeguard | Where |
|---|---|
| Generated object/file IDs; user names never used as paths; strict ID regex | `app/storage.py`, `app/routes.py` |
| Upload size limit (50 MiB), empty-file rejection, filename sanitising | `app/__init__.py`, `app/routes.py` |
| Parameterised SQL everywhere | `app/db.py` |
| CSRF token on every POST form | `app/security.py` |
| HTML auto-escaping of all user-derived content (incl. diffs) | Jinja2 templates; tested |
| Keys outside the database; refusal to start if a key is missing while protected records exist | `app/keys.py`, `app/services.py` |
| Operation and audit record in one transaction | `app/versioning.py` |
| Restore re-hashes the copied bytes before certifying a new version | `app/versioning.py` |
| Diffs only on content whose digest was verified over the exact bytes compared | `app/versioning.py` |
| Constant-time tag comparison | `app/audit.py` |
| Append-only triggers (accident guard only, not a security boundary) | `app/schema.sql` |
| Debug mode off by default; server bound to localhost | `README.md`, `scripts/demo.py` |
