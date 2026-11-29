"""Command-line tools: run with ``flask --app app <command>``."""
import click
from flask import current_app
from flask.cli import with_appcontext

from . import checks, db, services


def _services():
    return services.from_config(current_app.config, db.get_db())


@click.command("check")
@with_appcontext
@click.option("--no-files", is_flag=True, help="Skip re-hashing stored objects.")
def check_command(no_files):
    """Run the full system integrity check and print the findings.

    Exits with status 1 if anything was found, so it can be scheduled.
    """
    report = checks.run_system_check(_services(), check_files=not no_files, record=True)
    click.echo(f"Checked {report.versions_checked} version(s), {report.audit_records} audit "
               f"record(s), {report.checkpoints} checkpoint(s) in {report.duration_ms:.1f} ms.")
    for layer in checks.LAYERS:
        if layer not in report.ran:
            continue
        found = report.by_layer(layer)
        click.echo(f"  {checks.LAYER_TITLES[layer]}: {'OK' if not found else f'{len(found)} finding(s)'}")
        for f in found:
            where = " ".join(x for x in (f"file {f.file_id[:8]}" if f.file_id else "",
                                         f"v{f.version_no}" if f.version_no else "",
                                         f"record {f.seq}" if f.seq else "") if x)
            click.echo(f"    [{f.code}] {where}: {f.message}")
    if report.unanchored_records:
        click.echo(f"  {report.unanchored_records} audit record(s) after the latest checkpoint.")
    raise SystemExit(0 if report.ok else 1)


@click.command("checkpoint")
@with_appcontext
def checkpoint_command():
    """Write a checkpoint of the current audit-log head now."""
    svc = _services()
    checkpoint = svc.checkpoint_if_due(force=True)
    if checkpoint:
        click.echo(f"Checkpoint {checkpoint['cp_no']} covers audit record {checkpoint['seq']}.")
    else:
        click.echo("Nothing to checkpoint: the latest record is already covered.")


@click.command("audit-import-legacy")
@with_appcontext
@click.confirmation_option(prompt="This trusts the CURRENT database state of every version that "
                                  "has no audit record. Continue?")
def audit_import_legacy_command():
    """Record audit entries for versions created before the audit log existed."""
    count = checks.import_unaudited(_services())
    click.echo(f"Imported {count} version(s) into the audit log.")


def init_app(app):
    app.cli.add_command(check_command)
    app.cli.add_command(checkpoint_command)
    app.cli.add_command(audit_import_legacy_command)
