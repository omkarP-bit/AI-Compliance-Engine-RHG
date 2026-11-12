"""``ace ignore <RULE_ID>`` — write a suppression to ``.ace.yml``."""

from __future__ import annotations

import json

import click

from ace_compliance import ui
from ace_compliance.config_file import ConfigError, add_suppression
from ace_compliance.helpers import pick


@click.command(name="ignore")
@click.argument("rule_id")
@click.option("--file", "file_path", default=None,
              help="Only suppress this file (default: the whole repo)")
@click.option("--reason", default=None, help="Why this finding is safe to ignore")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (overrides the group default)")
@click.pass_context
def ignore(ctx, rule_id, file_path, reason, output):
    """Suppress a rule in the repo-local .ace.yml."""
    output = pick(output, ctx.obj.output, default="text")
    try:
        path, suppression, created = add_suppression(
            rule_id,
            file=file_path,
            reason=reason,
        )
    except ConfigError as exc:
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(1) from exc

    if output == "json":
        click.echo(
            json.dumps(
                {
                    "path": str(path),
                    "created": created,
                    "suppression": suppression.as_dict(),
                },
                indent=2,
            )
        )
        return

    console = ui.make_console(quiet=ctx.obj.quiet)
    if ctx.obj.quiet:
        click.echo(f"{'added' if created else 'exists'} {suppression.rule_id} {path}")
    else:
        ui.render_ignore(console, path, suppression, created)
