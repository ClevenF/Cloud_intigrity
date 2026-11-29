# Tamper-Evident Cloud Data Integrity Framework

Research prototype for **"A Lightweight Tamper-Evident Framework for Cloud Data
Integrity Verification and Violation Tracking"**. Its base paper is Ahmed,
Zubair & Tawfik (Scientific Reports, 2026), which anchors one SHA-256 hash per
file on an Ethereum smart contract. This project concentrates on the integrity
side and adds what that design leaves open: a protected history of every change,
versions, change reports, and an evaluation under graded attackers. It provides:

- **SHA-256 file integrity verification.** Detects modified, missing and
  unreadable files.
- **Append-only versioning** with digest-checked restore and line- and
  word-level comparison of text versions.
- **A tamper-evident audit log.** Records are hash-chained and authenticated
  with HMAC-SHA-256, and each version's reference digest is bound into the log.
- **Independent checkpoints** under a second key. They detect truncation,
  rollback and history rewritten with a stolen audit key.
- **A layered system check** that reports file, metadata, audit-log and
  checkpoint problems separately.
- **24 simulated attacks**, reproducible experiments, figures and a
  research-paper draft.

| Status | |
|---|---|
| Phases 1–9 | implemented, tested and documented |
| Automated tests | `python -m pytest`, 204 tests |
| Experiments | `python -m experiments.run_all`; results in `experiments/results/` |
| Paper | IEEE LaTeX source [`paper/ieee/`](paper/ieee/) (submission version); readable copy [`paper/paper.md`](paper/paper.md) |

---

## 1. Requirements

- Windows 10 or 11 (also works on macOS and Linux), with **VS Code** and its Python extension
- **Python 3.11 or newer** (developed with 3.14)
- About 4 GB of free disk space for the full experiment run (temporary files are removed afterwards)

## 2. Setup (PowerShell, VS Code terminal)

```powershell
cd cloud-integrity        # the folder you extracted
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

- If activation fails with "running scripts is disabled", run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then activate again.
- In VS Code, press `Ctrl+Shift+P`, choose **Python: Select Interpreter**, and pick
  `.venv\Scripts\python.exe`. New terminals then activate the environment
  automatically.

Dependencies (`requirements.txt`): Flask (web), pytest (tests), matplotlib
(charts). Everything else comes from the Python standard library: `hashlib`,
`hmac`, `sqlite3` and `difflib`.

## 3. Run the application

**Quickest way to see everything:** the demo builds sample files, attacks
them, and starts the server.

```powershell
python scripts/demo.py                 # open http://127.0.0.1:5000  (Ctrl+C to stop)
python scripts/demo.py --tamper-log    # also tamper with an audit record
```

The demo data lives in `instance/demo/` and is rebuilt on every run. Your
real data is not touched.

**Normal use, with your own data:**

```powershell
flask --app app run                    # http://127.0.0.1:5000
```

| Page | What it shows |
|---|---|
| **Files** | Upload files; per-file status combining all stored versions; *Verify all* |
| File page | Versions (upload new, restore, delete, compare), metadata-integrity status, verification history, audit trail for the file |
| Compare | Line- and word-level differences between two verified versions |
| **System check** | Runs all four integrity layers and reports each one separately |
| **Audit log** | Every recorded operation, with chain and HMAC status per record |
| **Checkpoints** | Checkpoint list and verification; write a checkpoint on demand |
| **Security events** | Integrity violations and system-check results |
| **Experiment results** | Tables and figures from the latest experiment run |

**Command line:**

```powershell
flask --app app check                  # full system check; exit code 1 if anything is wrong
flask --app app check --no-files       # history only (skip re-hashing files)
flask --app app checkpoint             # write a checkpoint now
flask --app app init-db                # create or migrate the database
flask --app app audit-import-legacy    # trust pre-audit data explicitly (asks for confirmation)
```

**Security note.** The server listens only on `127.0.0.1`, and there are no
user accounts. Do not run it with `--host 0.0.0.0`, and never combine that with
`--debug`.

## 4. Where data and keys live

| Path | Contents | Protect it? |
|---|---|---|
| `instance/integrity.sqlite3` | files, versions (reference digests), verifications, audit log | untrusted storage in the threat model |
| `instance/storage/<object-id>` | one stored object per version | untrusted storage |
| `instance/keys/audit_hmac.key` | audit HMAC key (64 hex chars) | **yes**: back it up and keep it away from the database |
| `instance/keys/checkpoint_hmac.key` | checkpoint HMAC key | **yes**: keep it separate from the audit key |
| `instance/checkpoints/checkpoints.jsonl` | checkpoints | **yes**: in deployment, put it on write-once or other-party storage |
| `instance/secret_key` | session cookie key (CSRF, flash messages only) | yes |

`instance/` is excluded from git. Keys are generated on first start. If a key
file disappears while records protected by it exist, the app refuses to start
rather than silently creating a new key. Settings can be overridden with
`FLASK_<SETTING>` environment variables, for example:

```powershell
$env:FLASK_CHECKPOINT_PATH = "D:\protected\checkpoints.jsonl"   # another drive or share
$env:AUDIT_HMAC_KEY = "<64+ hex characters>"                     # key from a secret store
flask --app app run
```

See [docs/architecture.md](docs/architecture.md#configuration) for every setting.

## 5. Tests

```powershell
python -m pytest            # about 1 minute; add -v for test names
python -m pytest -k attack  # just the attack-detection matrix
```

| Test file | Covers |
|---|---|
| `test_integrity.py`, `test_storage.py` | SHA-256 vectors, intact, modified, same-size-modified, missing and unreadable objects; ID and path validation |
| `test_routes.py`, `test_versioning.py`, `test_diffing.py` | upload validation, verification, versions, restore and delete rules, diffs, escaping |
| `test_audit.py` | canonical form; modification, deletion, insertion, reordering and reformatting of records; recomputed chain without key; truncation (documented limitation) |
| `test_checkpoints.py` | truncation, rollback, rewrite with audit key, forged, deleted or malformed checkpoints |
| `test_checks.py` | metadata cross-check codes, layer separation, recording, legacy import |
| `test_attacks.py` | **24 attacks × 4 variants**, asserting the threat model's expectation matrix; false-positive check |
| `test_pages.py`, `test_security.py` | every page, CSRF, figure-path validation, UI consistency |
| `test_keys_cli.py` | key creation and refusal, environment config, CLI, **concurrent writers**, schema migration |
| `test_migration.py` | Phase 1 databases upgrade without data loss |
| `test_experiments.py` | the experiment pipeline runs end to end |

## 6. Experiments

```powershell
python -m experiments.run_all           # full run, about 15–30 minutes
python -m experiments.run_all --quick   # a few minutes, fewer repetitions
```

Outputs, all generated and nothing typed in by hand:

- `experiments/results/environment.json`: machine, versions, git commit, parameters
- `experiments/results/raw/*.csv`: every trial and timing sample
- `experiments/results/tables/*.csv`: summaries, also shown on the Results page
- `experiments/results/summary.md`: all tables in Markdown
- `experiments/results/figures/*.png`: charts

Methodology and threats to validity: [docs/experiments.md](docs/experiments.md).

## 7. Manual walkthrough (5 minutes)

1. Run `python scripts/demo.py` and open http://127.0.0.1:5000.
2. **Files:** budget.csv shows `MODIFIED` and diagram.png shows `MISSING`
   (file-level attacks). invoice.txt shows `INTACT`, because its content
   *and* reference digest were replaced, which fools the baseline check.
3. Open **invoice.txt**. A red *Metadata integrity* box reports
   `REFERENCE_MISMATCH`: the database no longer matches the authenticated
   audit log.
4. **System check**, then **Run full system check.** File, metadata, audit and
   checkpoint layers are reported separately.
5. **contract.txt**, then **Compare with v3** on v4, shows changed lines with
   highlighted words. Restore and delete buttons write audit records that you
   can see on the **Audit log** page.
6. Stop the demo and run `python scripts/demo.py --tamper-log`. The **Audit
   log** page now flags the edited record (`BAD_RECORD_HASH`, `BAD_HMAC`).
7. Tamper by hand, outside the demo, in a second PowerShell window. Get object
   IDs with:
   `python -c "import sqlite3; print(sqlite3.connect('instance/integrity.sqlite3').execute('select version_no, object_id from versions').fetchall())"`
   then run `Add-Content instance\storage\<object-id> "x"` and verify again.

## 8. Project layout

```
app/                       the framework and web app
  __init__.py              application factory, configuration, key loading
  storage.py integrity.py  object store, SHA-256 verification
  versioning.py diffing.py versions, restore/delete, comparisons
  audit.py checkpoints.py  tamper-evident log, independent checkpoints
  keys.py services.py      key handling, component wiring
  checks.py                four-layer system integrity check
  db.py schema.sql         SQLite schema v3, migrations, queries
  routes.py cli.py security.py templates/
experiments/               env.py attacks.py detection.py baseline.py performance.py plots.py run_all.py
  results/                 generated by run_all (raw, tables, figures, summary.md)
tests/                     pytest suite (204 tests)
scripts/                   demo.py, make_architecture_diagram.py, make_workflow_diagrams.py
docs/                      base_paper_analysis, threat_model, architecture, literature_review,
                           experiments, references, figures/
paper/ieee/                IEEE conference LaTeX source (main.tex, refs.bib, figures/)
paper/paper.md             readable Markdown copy of the paper
references/                base paper (Ahmed, Zubair & Tawfik, Sci. Rep. 2026)
```

## 9. Known limitations

These are summarised here. The full list is in
[docs/threat_model.md](docs/threat_model.md#7-residual-risks-and-known-limitations).

- **Simulated separation of trust domains.** On one PC, the checkpoint store
  and keys are separate files, not separate trust domains. Detecting rollback
  and stolen-key rewrites relies on that separation in real deployments.
- **Two attacks are not detectable by design.** An attacker who can delete
  from the checkpoint store, or who holds every key and store, can present a
  consistent past state. The experiments confirm this.
- **Limited verifiability and key handling.** HMAC means only key holders can
  verify, and there is no forward security or key rotation.
- **Simple storage and diffing.** Versions are full copies (no
  deduplication), and diffs are limited to UTF-8 text up to 512 KiB.
- **Local prototype only.** It is single-user with no authentication, uses
  local storage, and has not been tested on real cloud services.
