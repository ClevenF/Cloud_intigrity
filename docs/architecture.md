# Architecture

![Architecture](figures/architecture.png)

*Regenerate with `python scripts/make_architecture_diagram.py`.*

## Modules

| Module | Responsibility | Depends on |
|---|---|---|
| `app/storage.py` | Local object store standing in for cloud object storage. Objects are named by generated 32-hex IDs, written to a temporary file and renamed into place, and hashed while being written. | — |
| `app/integrity.py` | SHA-256 hashing and verification of one object: `INTACT`, `MODIFIED`, `MISSING`, `ERROR`. | — |
| `app/diffing.py` | Line-level comparison (difflib) with word-level highlighting of changed lines. Non-UTF-8 or oversized content is compared as a whole. | — |
| `app/db.py` | SQLite connection, schema creation and step-by-step migration (v1→v2→v3), `transaction()` with `BEGIN IMMEDIATE`, parameterised queries. | — |
| `app/audit.py` | Canonical serialisation, hash chaining, HMAC-SHA-256 tags, chain verification. | `db` |
| `app/checkpoints.py` | Authenticated, chained checkpoints of the log head in an append-only JSON-lines file, and verification of the log against them. | `db`, `audit` |
| `app/keys.py` | Loading the audit and checkpoint keys from environment variables or key files. New keys are created only when nothing they protect exists yet. | — |
| `app/services.py` | Bundles store, audit log and checkpoint store per connection. `write()` = one transaction + checkpoint if due. | all of the above |
| `app/versioning.py` | Create file, add version, restore (digest-checked), authorised deletion (tombstone), verify, compare. Every state change and its audit record are written in one transaction. | `services`, `diffing`, `integrity` |
| `app/checks.py` | System integrity check: file, metadata, audit-log and checkpoint layers. Legacy import. | `versioning`, `audit`, `checkpoints` |
| `app/routes.py`, `templates/` | Web interface. | `checks`, `versioning` |
| `app/cli.py` | `flask --app app check`, `checkpoint`, `audit-import-legacy`, `init-db`. | `checks` |
| `experiments/` | Workload generation, attack simulation, baseline system, measurements, figures. | `app` (no Flask) |

## Data model (schema version 3)

```
files(id PK, original_name, created_at)
versions(id PK, file_id FK, version_no, object_id UNIQUE, uploaded_name, size_bytes, sha256,
         created_at, restored_from, deleted_at)               UNIQUE(file_id, version_no)
verifications(id PK, file_id FK, version_id FK, verified_at, status, expected_sha256,
              observed_sha256, observed_size, duration_ms, detail)
audit_log(seq PK, event_id UNIQUE, event_type, file_id, version_no, timestamp, details,
          prev_hash, record_hash, hmac)                        + append-only triggers
```

Checkpoint file (one JSON object per line):

```
{"cp_hash":…, "cp_no":n, "created_at":…, "mac":…, "prev_cp_hash":…, "record_hash":…, "seq":s, "v":1}
```

## Audit record format

Hash and HMAC inputs are the canonical JSON (sorted keys, no whitespace,
ASCII escapes, integers only) of:

```json
{"details": {...}, "event_id": "…", "event_type": "…", "file_id": "…"|null,
 "prev_hash": "…", "seq": n, "timestamp": "…", "v": 1, "version_no": n|null}
```

| Event | Written when | `details` |
|---|---|---|
| `file_created` | upload of a new file | `name` |
| `version_created` | upload (v1 or later) | `object_id`, `sha256`, `size`, `restored_from` = null |
| `version_restored` | restore of an older version | as above, `restored_from` = source version |
| `version_deleted` | authorised deletion of an old version | `object_id` |
| `verification` | a version verified `INTACT` | `status`, `action` |
| `integrity_violation` | verification found `MODIFIED`/`MISSING`/`ERROR`, or a restore was refused | `status`, `action`, `observed_sha256` if any |
| `system_check` | a full system check is run from the UI/CLI | `ok`, finding counts per layer |
| `legacy_import` | operator imports pre-audit versions | full version description + `deleted` |

The details are minimised on purpose: no user content and no file names
beyond the display name at creation.

## Main flows

**Upload.** The object is streamed to a temporary file and hashed at the same
time, then renamed into place. In one transaction the `files` row, the
`versions` row, `file_created` and `version_created` are written. After the
commit, a checkpoint of the new log head is written if one is due. If the
transaction fails, the object is deleted.

**Verify.** Every live version is re-hashed *outside* the write lock. The
results are then written in one transaction: one `verifications` row and one
`verification` or `integrity_violation` record per version.

**Restore.** The source object is copied and hashed while copying. If the
copy's digest differs from the source's reference digest, the copy is
discarded, an `integrity_violation` record is written, and the restore is
refused. Otherwise a new version is created with `restored_from` set.

**System check.** The four layers run independently:
1. **File:** re-hash each live version and compare with the DB digest.
2. **Audit:** walk the log, checking sequence, links, hashes and tags.
3. **Metadata:** rebuild the expected `files`/`versions` state from
   individually authentic records and compare it with the database.
4. **Checkpoints:** verify each checkpoint's hash, tag and link, then check
   that each covered record still exists with the same hash.

## Configuration

All settings live in `app/__init__.py` and can be overridden with
`FLASK_<NAME>` environment variables (for example
`FLASK_CHECKPOINT_PATH`). The keys can also come from `AUDIT_HMAC_KEY` and
`CHECKPOINT_HMAC_KEY` (hex, ≥ 32 bytes).

| Setting | Default | Meaning |
|---|---|---|
| `DATABASE` | `instance/integrity.sqlite3` | SQLite file |
| `STORAGE_DIR` | `instance/storage` | object store |
| `MAX_CONTENT_LENGTH` | 50 MiB | upload limit |
| `AUDIT_KEY_PATH` | `instance/keys/audit_hmac.key` | audit key file |
| `CHECKPOINTS_ENABLED` | `True` | enable checkpoints |
| `CHECKPOINT_PATH` | `instance/checkpoints/checkpoints.jsonl` | checkpoint file; put it on another trust domain in deployment |
| `CHECKPOINT_KEY_PATH` | `instance/keys/checkpoint_hmac.key` | checkpoint key file |
| `CHECKPOINT_INTERVAL` | `1` | write a checkpoint once this many records are unanchored |
| `RESULTS_DIR` | `experiments/results` | where the Results page reads from |
