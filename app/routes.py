"""HTTP routes: files and versions, audit log, integrity checks, checkpoints, results."""
import csv
import json
import os
import re

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request,
                   send_from_directory, url_for)
from werkzeug.utils import secure_filename

from . import audit, checks, db, explain, services, versioning
from .integrity import ERROR, INTACT, MISSING, MODIFIED
from .storage import EmptyObjectError, is_valid_object_id
from .versioning import VersioningError

bp = Blueprint("main", __name__)
bp.add_app_template_global(explain.finding, "explain")
bp.add_app_template_global(explain.status, "explain_status")
bp.add_app_template_global(explain.LAYER_SUMMARY, "layer_names")

MAX_NAME_LENGTH = 255
AUDIT_PAGE_SIZE = 50
FLASH_CATEGORY = {INTACT: "success", MODIFIED: "danger", MISSING: "danger", ERROR: "warning"}
RESULT_FIGURE_RE = r"^[a-z0-9_\-]+\.png$"


class UploadError(Exception):
    pass


def _svc():
    if "svc" not in g:
        g.svc = services.from_config(current_app.config, db.get_db())
    return g.svc


def _get_file_or_404(file_id):
    if not is_valid_object_id(file_id):
        abort(404)
    row = db.get_file(db.get_db(), file_id)
    if row is None:
        abort(404)
    return row


def _get_version_or_404(file_id, version_no):
    version = db.get_version(db.get_db(), file_id, version_no)
    if version is None:
        abort(404)
    return version


def _uploaded_file():
    """Return ``(stream, safe_name)`` for the submitted file or raise UploadError."""
    upload = request.files.get("file")
    if upload is None:
        raise UploadError("Invalid request: no file field was submitted.")
    if not upload.filename:
        raise UploadError("No file selected.")
    name = secure_filename(upload.filename)[:MAX_NAME_LENGTH]
    if not name:
        raise UploadError("The file name is not valid.")
    return upload.stream, name


def _render_index(status=200):
    conn = db.get_db()
    files, statuses = db.list_files(conn), versioning.file_statuses(conn)
    present = {statuses.get(f["id"]) or explain.NOT_VERIFIED for f in files}
    shown = [s for s in (MODIFIED, MISSING, ERROR, explain.NOT_VERIFIED, INTACT) if s in present]
    return render_template("index.html", files=files, statuses=statuses,
                           shown_statuses=shown), status


def _render_file_detail(file_row, status=200):
    conn = db.get_db()
    versions = db.list_versions(conn, file_row["id"])
    live = [v for v in versions if not v["deleted_at"]]
    events, _ = db.list_audit_records(conn, 100, 0, file_id=file_row["id"])
    return render_template(
        "file_detail.html",
        file=file_row,
        versions=versions,
        live_versions=live,
        current=versions[0],
        overall=versioning.overall_status([v["last_status"] for v in live]),
        previous_live={v["version_no"]: _previous(live, v) for v in live},
        history=db.list_verifications(conn, file_row["id"]),
        metadata_findings=checks.check_metadata(_svc(), file_id=file_row["id"]),
        events=events,
    ), status


def _previous(live, version):
    """The nearest older live version, for the 'compare with previous' link."""
    older = [v["version_no"] for v in live if v["version_no"] < version["version_no"]]
    return max(older) if older else None


def _flash_results(label, results):
    counts, text = versioning.summarise(results)
    if set(counts) == {INTACT}:
        flash(f"{label}: verified {len(results)} version(s): {text}. "
              "Everything matches its saved fingerprint.", "success")
    else:
        flash(f"{label}: verified {len(results)} version(s): {text}. "
              "Some stored content was changed or removed outside the app.", "danger")


# --- files and versions ------------------------------------------------------

@bp.get("/")
def index():
    return _render_index()


@bp.post("/upload")
def upload():
    try:
        stream, name = _uploaded_file()
        file_id, _ = versioning.create_file(_svc(), stream, name)
    except UploadError as exc:
        flash(str(exc), "danger")
        return _render_index(400)
    except EmptyObjectError:
        flash("Empty files cannot be stored.", "danger")
        return _render_index(400)
    flash(f"Uploaded {name} as version 1. Reference SHA-256 digest recorded in the audit log.",
          "success")
    return redirect(url_for("main.file_detail", file_id=file_id))


@bp.get("/files/<file_id>")
def file_detail(file_id):
    return _render_file_detail(_get_file_or_404(file_id))


@bp.post("/files/<file_id>/versions")
def upload_version(file_id):
    file_row = _get_file_or_404(file_id)
    try:
        stream, name = _uploaded_file()
        version = versioning.add_version(_svc(), file_id, stream, name)
    except UploadError as exc:
        flash(str(exc), "danger")
        return _render_file_detail(file_row, 400)
    except EmptyObjectError:
        flash("Empty files cannot be stored.", "danger")
        return _render_file_detail(file_row, 400)
    except VersioningError as exc:
        flash(str(exc), exc.category)
        return redirect(url_for("main.file_detail", file_id=file_id))
    flash(f"Stored {name} as version {version['version_no']}. "
          "Previous versions are preserved.", "success")
    return redirect(url_for("main.file_detail", file_id=file_id))


@bp.post("/files/<file_id>/versions/<int:version_no>/restore")
def restore_version(file_id, version_no):
    _get_file_or_404(file_id)
    version = _get_version_or_404(file_id, version_no)
    try:
        new = versioning.restore_version(_svc(), version)
    except VersioningError as exc:
        flash(str(exc), exc.category)
    else:
        flash(f"Restored version {version_no} as new version {new['version_no']}.", "success")
    return redirect(url_for("main.file_detail", file_id=file_id))


@bp.post("/files/<file_id>/versions/<int:version_no>/delete")
def delete_version(file_id, version_no):
    _get_file_or_404(file_id)
    version = _get_version_or_404(file_id, version_no)
    try:
        versioning.delete_version(_svc(), version)
    except VersioningError as exc:
        flash(str(exc), exc.category)
    else:
        flash(f"Deleted the stored content of version {version_no}. "
              "Its metadata is kept in the history.", "success")
    return redirect(url_for("main.file_detail", file_id=file_id))


@bp.get("/files/<file_id>/compare")
def compare(file_id):
    file_row = _get_file_or_404(file_id)
    old_no = request.args.get("old", type=int)
    new_no = request.args.get("new", type=int)
    if old_no is None or new_no is None:
        abort(400, description="Choose two versions to compare.")
    if old_no == new_no:
        abort(400, description="Choose two different versions to compare.")
    old = _get_version_or_404(file_id, old_no)
    new = _get_version_or_404(file_id, new_no)
    try:
        comparison = versioning.compare_versions(_svc().store, old, new)
    except VersioningError as exc:
        flash(str(exc), exc.category)
        return redirect(url_for("main.file_detail", file_id=file_id))
    return render_template("compare.html", file=file_row, old=old, new=new, cmp=comparison)


@bp.post("/files/<file_id>/verify")
def verify(file_id):
    file_row = _get_file_or_404(file_id)
    svc = _svc()
    results = versioning.verify_versions(svc, db.live_versions(svc.conn, file_id))
    _flash_results(file_row["original_name"], results)
    for version, result in results:
        if result.status != INTACT:
            e = explain.finding(result.status)
            reason = f" ({result.detail})" if result.status == ERROR else ""
            flash(f"File integrity: version {version['version_no']}: {result.status}. "
                  f"{e.headline}: {e.meaning}{reason} {e.action}", FLASH_CATEGORY[result.status])
    for finding in checks.check_metadata(svc, file_id=file_id):
        e = explain.finding(finding.code, finding.message)
        flash(f"Metadata integrity: {_where(finding)}{e.headline}. {e.meaning} "
              f"[{finding.code}]", "danger")
    return redirect(url_for("main.file_detail", file_id=file_id))


@bp.post("/verify-all")
def verify_all():
    svc = _svc()
    results = versioning.verify_versions(svc, db.live_versions(svc.conn))
    if not results:
        flash("There are no files to verify.", "info")
    else:
        files = len({version["file_id"] for version, _ in results})
        _flash_results(f"{files} file(s)", results)
    return redirect(url_for("main.index"))


def _where(finding):
    parts = []
    if finding.version_no:
        parts.append(f"version {finding.version_no}")
    if finding.seq:
        parts.append(f"record {finding.seq}")
    return (", ".join(parts) + ": ") if parts else ""


# --- audit log, integrity checks, checkpoints --------------------------------

@bp.get("/audit")
def audit_log():
    conn = db.get_db()
    page = max(request.args.get("page", 1, type=int), 1)
    event_type = request.args.get("type", "")
    types = [event_type] if event_type in audit.EVENT_TYPES else None
    rows, total = db.list_audit_records(conn, AUDIT_PAGE_SIZE, (page - 1) * AUDIT_PAGE_SIZE,
                                        event_types=types)
    chain = _svc().audit.verify_chain(conn)
    bad = {}
    for f in chain.findings:
        bad.setdefault(f.seq, []).append(f)
    pages = max((total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE, 1)
    return render_template("audit.html", rows=rows, total=total, page=page, pages=pages,
                           event_type=event_type if types else "", event_types=audit.EVENT_TYPES,
                           chain=chain, bad=bad, details=_parse_details)


@bp.get("/security")
def security_events():
    conn = db.get_db()
    page = max(request.args.get("page", 1, type=int), 1)
    rows, total = db.list_audit_records(conn, AUDIT_PAGE_SIZE, (page - 1) * AUDIT_PAGE_SIZE,
                                        event_types=list(audit.SECURITY_EVENT_TYPES))
    names = {row["id"]: row["original_name"] for row in db.all_files(conn)}
    pages = max((total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE, 1)
    return render_template("security.html", rows=rows, total=total, page=page, pages=pages,
                           names=names, details=_parse_details)


@bp.get("/integrity")
def integrity_page():
    rows, _ = db.list_audit_records(db.get_db(), 10, 0, event_types=[audit.SYSTEM_CHECK])
    return render_template("integrity.html", report=None, recent=rows, details=_parse_details)


@bp.post("/integrity")
def run_integrity_check():
    report = checks.run_system_check(_svc(), check_files=not request.form.get("skip_files"),
                                     record=True)
    rows, _ = db.list_audit_records(db.get_db(), 10, 0, event_types=[audit.SYSTEM_CHECK])
    names = {row["id"]: row["original_name"] for row in db.all_files(db.get_db())}
    return render_template("integrity.html", report=report, recent=rows, names=names,
                           layers=checks.LAYERS, titles=checks.LAYER_TITLES,
                           details=_parse_details)


@bp.get("/checkpoints")
def checkpoints_page():
    svc = _svc()
    entries, report = [], None
    if svc.checkpoints is not None:
        report = svc.checkpoints.verify(svc.conn, interval=svc.checkpoint_interval)
        for raw in svc.checkpoints.read_lines()[-100:][::-1]:
            try:
                entries.append(json.loads(raw))
            except ValueError:
                entries.append({"malformed": raw.decode("ascii", "replace")})
    return render_template("checkpoints.html", enabled=svc.checkpoints is not None,
                           entries=entries, report=report, interval=svc.checkpoint_interval,
                           path=svc.checkpoints.path if svc.checkpoints else None,
                           head=db.audit_head(svc.conn))


@bp.post("/checkpoints")
def create_checkpoint():
    svc = _svc()
    if svc.checkpoints is None:
        abort(400, description="Checkpoints are disabled in the configuration.")
    checkpoint = svc.checkpoint_if_due(force=True)
    if checkpoint:
        flash(f"Checkpoint {checkpoint['cp_no']} written for audit record {checkpoint['seq']}.",
              "success")
    else:
        flash("The latest audit record is already covered by a checkpoint.", "info")
    return redirect(url_for("main.checkpoints_page"))


def _parse_details(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return {"unparseable": str(text)}


# --- experiment results ------------------------------------------------------

@bp.get("/results")
def results_page():
    results_dir = current_app.config["RESULTS_DIR"]
    figures_dir = os.path.join(results_dir, "figures")
    figures = sorted(f for f in os.listdir(figures_dir) if f.endswith(".png")) \
        if os.path.isdir(figures_dir) else []
    tables = []
    tables_dir = os.path.join(results_dir, "tables")
    if os.path.isdir(tables_dir):
        for name in sorted(os.listdir(tables_dir)):
            if name.endswith(".csv"):
                with open(os.path.join(tables_dir, name), newline="", encoding="utf-8") as fh:
                    rows = list(csv.reader(fh))
                if rows:
                    title = re.sub(r"^\d+_", "", name[:-4]).replace("_", " ")
                    tables.append({"name": title, "header": rows[0],
                                   "rows": rows[1:]})
    environment = None
    env_path = os.path.join(results_dir, "environment.json")
    if os.path.exists(env_path):
        with open(env_path, encoding="utf-8") as fh:
            environment = json.load(fh)
    return render_template("results.html", figures=figures, tables=tables,
                           environment=environment)


@bp.get("/results/figures/<name>")
def result_figure(name):
    if not re.fullmatch(RESULT_FIGURE_RE, name):
        abort(404)
    return send_from_directory(os.path.join(current_app.config["RESULTS_DIR"], "figures"), name)


# --- template helpers and error pages --------------------------------------

@bp.app_template_filter("filesize")
def filesize(num_bytes):
    if num_bytes is None:
        return "-"
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB"):
        if size < 1024 or unit == "MiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


@bp.app_template_filter("fromjson")
def fromjson(text):
    return _parse_details(text)


@bp.app_template_filter("utc")
def utc(timestamp):
    return f"{timestamp[:19].replace('T', ' ')} UTC" if timestamp else "-"


@bp.app_errorhandler(400)
@bp.app_errorhandler(404)
@bp.app_errorhandler(405)
@bp.app_errorhandler(413)
def http_error(err):
    messages = {
        404: "The requested file or page does not exist.",
        405: "This action is not allowed with this request method.",
        413: f"The upload exceeds the {current_app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MiB limit.",
    }
    message = messages.get(err.code, err.description)
    return render_template("error.html", code=err.code, name=err.name, message=message), err.code
