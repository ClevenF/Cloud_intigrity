"""Application factory for the cloud data integrity research prototype."""
import os
import secrets

from flask import Flask

from . import cli, db, routes, security, services


def _load_secret_key(instance_path):
    """Return the Flask session key: environment variable first, else a local file.

    This key only signs session cookies (flash messages, CSRF token). It is
    unrelated to file integrity and to the audit and checkpoint keys. The file
    lives in ``instance/``, which is excluded from source control.
    """
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key
    key_path = os.path.join(instance_path, "secret_key")
    if not os.path.exists(key_path):
        with open(key_path, "w", encoding="ascii") as fh:
            fh.write(secrets.token_hex(32))
    with open(key_path, encoding="ascii") as fh:
        return fh.read().strip()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    project_root = os.path.dirname(app.root_path)

    app.config.from_mapping(
        DATABASE=os.path.join(app.instance_path, "integrity.sqlite3"),
        STORAGE_DIR=os.path.join(app.instance_path, "storage"),
        MAX_CONTENT_LENGTH=50 * 1024 * 1024,  # 50 MiB upload limit
        CSRF_ENABLED=True,
        # Audit log key (HMAC-SHA-256). Env var AUDIT_HMAC_KEY (hex) overrides the file.
        AUDIT_KEY_PATH=os.path.join(app.instance_path, "keys", "audit_hmac.key"),
        # Independent checkpoints: a separate file and a separate key
        # (env var CHECKPOINT_HMAC_KEY overrides the key file).
        CHECKPOINTS_ENABLED=True,
        CHECKPOINT_PATH=os.path.join(app.instance_path, "checkpoints", "checkpoints.jsonl"),
        CHECKPOINT_KEY_PATH=os.path.join(app.instance_path, "keys", "checkpoint_hmac.key"),
        CHECKPOINT_INTERVAL=1,  # checkpoint after every write that adds audit records
        RESULTS_DIR=os.path.join(project_root, "experiments", "results"),
    )
    # Any setting can be overridden with a FLASK_-prefixed environment variable,
    # e.g. FLASK_CHECKPOINT_PATH=D:\checkpoints\checkpoints.jsonl
    app.config.from_prefixed_env()
    if test_config is not None:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = _load_secret_key(app.instance_path)

    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)
    db.init_app(app)
    conn = db.connect(app.config["DATABASE"])
    try:
        services.load_keys(app.config, conn)
    finally:
        conn.close()
    security.init_app(app)
    cli.init_app(app)
    app.register_blueprint(routes.bp)
    return app
