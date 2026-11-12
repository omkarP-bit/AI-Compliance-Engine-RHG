"""``ace explain <RULE_ID>`` — why a rule fires and how to fix or suppress it."""

from __future__ import annotations

import json
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

import click

from ace_compliance import ui
from ace_compliance.helpers import pick
from ace_compliance.rule_docs import explain as lookup_rule


def _version() -> str:
    try:
        return _pkg_version("ace-compliance")
    except PackageNotFoundError:
        return "0.0.0+unknown"


@click.command(name="explain")
@click.argument("rule_id")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (overrides the group default)")
@click.option("--no-color", is_flag=True, default=False,
              help="Disable color (NO_COLOR is also respected)")
@click.pass_context
def explain(ctx, rule_id, output, no_color):
    """Explain a rule: why it fires, an example, the fix, and suppression."""
    output = pick(output, ctx.obj.output, default="text")
    doc = lookup_rule(rule_id)

    if output == "json":
        click.echo(json.dumps(doc.as_dict(), indent=2))
        return

    console = ui.make_console(no_color=no_color, quiet=ctx.obj.quiet)
    ui.render_explain(console, doc, version=_version())
