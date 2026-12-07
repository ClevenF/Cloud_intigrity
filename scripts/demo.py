"""Start the web interface with a freshly built demonstration dataset.

The demo data lives in instance/demo/ (database, objects, keys, checkpoints),
separate from the real installation, and is rebuilt from scratch on every run.
It contains:

  contract.txt  four versions with text edits and a restore, all intact
  budget.csv    two versions; version 1 is then edited on disk       -> file integrity: MODIFIED
  diagram.png   binary file whose stored object is deleted on disk   -> file integrity: MISSING
  invoice.txt   content AND reference digest replaced by an attacker -> passes the file check,
                                                                        caught by metadata integrity
  notes.txt     a single version that has not been verified yet

With --tamper-log, one audit record is also edited in place, so the audit-log
layer fails too.

With --truncate-log, the newest audit records are deleted at the very end. What
is left is still a valid, correctly signed chain, so the audit-log layer passes;
only the checkpoint layer notices that the log is shorter than the latest
checkpoint says (LOG_TRUNCATED).

With --clean, no attacks are made: every file is INTACT and every layer of the
system check passes. Use it to show a healthy system first.

Usage (from the project root, with the virtual environment active):
    python scripts/demo.py                # then open http://127.0.0.1:5000
    python scripts/demo.py --tamper-log
    python scripts/demo.py --truncate-log
    python scripts/demo.py --clean
    python scripts/demo.py --port 5001
"""
import argparse
import hashlib
import io
import os
import shutil
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import create_app, db, services, versioning  # noqa: E402

CONTRACT = [
    b"SERVICE AGREEMENT\n\nParty A: Northwind Ltd\nParty B: Contoso Storage\n\n"
    b"1. Term: 12 months from signature.\n2. Fee: 1,200 EUR per month.\n"
    b"3. Data is stored in region eu-west.\n4. Either party may terminate with 30 days notice.\n",
    b"SERVICE AGREEMENT\n\nParty A: Northwind Ltd\nParty B: Contoso Storage\n\n"
    b"1. Term: 24 months from signature.\n2. Fee: 1,100 EUR per month.\n"
    b"3. Data is stored in region eu-west.\n4. Either party may terminate with 30 days notice.\n",
    b"SERVICE AGREEMENT\n\nParty A: Northwind Ltd\nParty B: Contoso Storage\n\n"
    b"1. Term: 24 months from signature.\n2. Fee: 1,100 EUR per month.\n"
    b"3. Data is stored in region eu-west and replicated to eu-north.\n"
    b"4. Either party may terminate with 60 days notice.\n5. Audit logs are retained for 7 years.\n",
]
BUDGET = [
    b"item,amount\nservers,4000\nstorage,1500\nsupport,800\n",
    b"item,amount\nservers,4200\nstorage,1500\nsupport,800\ntraining,300\n",
]
INVOICE = b"INVOICE 2026-0042\nAmount due: 1,100 EUR\nPay to: IBAN DE00 1234 5678 9012\n"
FORGED_INVOICE = b"INVOICE 2026-0042\nAmount due: 1,100 EUR\nPay to: IBAN XX99 9999 9999 9999\n"
DIAGRAM = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4  # small binary stand-in
NOTES = b"Meeting notes\n- review retention policy\n- schedule integrity audit\n"


def build(app, tamper_log, truncate_log=False, clean=False):
    conn = db.connect(app.config["DATABASE"])
    svc = services.from_config(app.config, conn)

    def new(name, *contents):
        file_id, _ = versioning.create_file(svc, io.BytesIO(contents[0]), name)
        for content in contents[1:]:
            versioning.add_version(svc, file_id, io.BytesIO(content), name)
        return file_id

    def path(file_id, version_no):
        return svc.store.path_for(db.get_version(conn, file_id, version_no)["object_id"])

    notes = new("notes.txt", NOTES)
    invoice = new("invoice.txt", INVOICE)
    diagram = new("diagram.png", DIAGRAM)
    budget = new("budget.csv", *BUDGET)
    contract = new("contract.txt", *CONTRACT)
    versioning.restore_version(svc, db.get_version(conn, contract, 2))  # v4 = copy of v2

    attacked = (contract, budget, diagram, invoice)
    for file_id in attacked:  # all INTACT before the attacks
        versioning.verify_versions(svc, db.live_versions(conn, file_id))
    if clean:
        versioning.verify_versions(svc, db.live_versions(conn, notes))
        conn.close()
        return
    conn.close()

    # --- simulated attacks, made directly on storage and database ---
    with open(path_raw(app, budget, 1), "r+b") as fh:
        fh.write(b"ITEM")                                   # edit an old version
    os.remove(path_raw(app, diagram, 1))                    # delete an object
    with open(path_raw(app, invoice, 1), "wb") as fh:       # replace content...
        fh.write(FORGED_INVOICE)
    raw = sqlite3.connect(app.config["DATABASE"])           # ...and its reference digest
    raw.execute("UPDATE versions SET sha256 = ?, size_bytes = ? WHERE file_id = ?",
                (hashlib.sha256(FORGED_INVOICE).hexdigest(), len(FORGED_INVOICE), invoice))
    if tamper_log:
        raw.execute("DROP TRIGGER audit_log_no_update")
        raw.execute("UPDATE audit_log SET details = '{\"name\":\"renamed.txt\"}' WHERE seq = 1")
    raw.commit()
    raw.close()

    conn = db.connect(app.config["DATABASE"])
    svc = services.from_config(app.config, conn)
    for file_id in attacked:  # the baseline check now sees the A1 attacks only
        versioning.verify_versions(svc, db.live_versions(conn, file_id))
    conn.close()

    if truncate_log:  # cut the newest records off the end of the log
        raw = sqlite3.connect(app.config["DATABASE"])
        raw.execute("DROP TRIGGER audit_log_no_delete")
        head = raw.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
        raw.execute("DELETE FROM audit_log WHERE seq > ?", (head - TRUNCATE_RECORDS,))
        raw.commit()
        raw.close()


TRUNCATE_RECORDS = 3


def path_raw(app, file_id, version_no):
    conn = db.connect(app.config["DATABASE"])
    try:
        object_id = db.get_version(conn, file_id, version_no)["object_id"]
    finally:
        conn.close()
    return os.path.join(app.config["STORAGE_DIR"], object_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--tamper-log", action="store_true",
                        help="also edit an audit record, so the audit-log layer fails")
    parser.add_argument("--truncate-log", action="store_true",
                        help="also delete the newest audit records, so only the checkpoint layer fails")
    parser.add_argument("--clean", action="store_true",
                        help="make no attacks: every file and every check layer is intact")
    args = parser.parse_args()
    if args.clean and (args.tamper_log or args.truncate_log):
        parser.error("--clean cannot be combined with --tamper-log or --truncate-log")

    demo_dir = os.path.join(ROOT, "instance", "demo")
    shutil.rmtree(demo_dir, ignore_errors=True)
    os.makedirs(demo_dir)
    app = create_app({
        "DATABASE": os.path.join(demo_dir, "demo.sqlite3"),
        "STORAGE_DIR": os.path.join(demo_dir, "storage"),
        "AUDIT_KEY_PATH": os.path.join(demo_dir, "keys", "audit_hmac.key"),
        "CHECKPOINT_KEY_PATH": os.path.join(demo_dir, "keys", "checkpoint_hmac.key"),
        "CHECKPOINT_PATH": os.path.join(demo_dir, "checkpoints", "checkpoints.jsonl"),
    })
    build(app, args.tamper_log, args.truncate_log, args.clean)
    print(f"Demo data built in {demo_dir}")
    print(f"Open http://127.0.0.1:{args.port}  (press Ctrl+C to stop)")
    print("Then open 'System check' and run it to see all four integrity layers.")
    app.run(host="127.0.0.1", port=args.port, debug=False)


if __name__ == "__main__":
    main()
