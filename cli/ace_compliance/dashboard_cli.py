"""``ace dashboard`` — one-screen scan summary."""

from __future__ import annotations

import asyncio
import json
import time
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

import click

from ace_compliance import ui
from ace_compliance.config import EndpointError, resolve_ace_url
from ace_compliance.config_file import ConfigError, load_suppressions
from ace_compliance.helpers import PROFILE_CHOICES, pick
from ace_compliance.report import build_scan_result, to_json_dict
from ace_compliance.scan_core import NoArtifactsError, build_payload, prepare_targets


def _version() -> str:
    try:
        return _pkg_version("ace-compliance")
    except PackageNotFoundError:
        return "0.0.0+unknown"


@click.command(name="dashboard")
@click.argument("paths", nargs=-1, type=click.Path(exists=True))
@click.option("--env", default="production", help="Target environment")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (overrides the group default)")
@click.option("--min-severity", type=click.Choice(
                  ["info", "low", "medium", "high", "critical"],
                  case_sensitive=False),
              default="info", show_default=True,
              help="Only show findings at or above this severity")
@click.option("--no-color", is_flag=True, default=False,
              help="Disable color (NO_COLOR is also respected)")
@click.option("--backend-path", multiple=True, type=click.Path(exists=True),
              help="Backend source file or directory to analyze (repeatable)")
@click.option("--all", "scan_all", is_flag=True, help="Scan all supported artifacts in current directory")
@click.option("--infra", is_flag=True, help="Scan common infra dirs (k8s, infra, manifests, terraform)")
@click.option("--backend", "scan_backend", is_flag=True, help="Auto-scan common backend dirs")
@click.option("--profile", type=click.Choice(PROFILE_CHOICES), default=None,
              envvar="ACE_PROFILE", help="Deployment profile (overrides the group default)")
@click.option("--ace-url", default=None, help="ACE service URL (overrides the profile)")
@click.option("--timeout", type=float, default=None, help="Request timeout in seconds")
@click.pass_context
def dashboard(
    ctx,
    paths,
    env,
    output,
    min_severity,
    no_color,
    backend_path,
    scan_all,
    infra,
    scan_backend,
    profile,
    ace_url,
    timeout,
):
    """Show a one-screen risk dashboard for a scan."""
    from ace_compliance.cli import ScanServiceError, _post_scan

    g = ctx.obj
    output = pick(output, g.output, default="text")
    timeout = pick(timeout, g.timeout, default=30.0)
    try:
        resolved_ace = resolve_ace_url(pick(profile, g.profile), pick(ace_url, g.ace_url))
    except EndpointError as exc:
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(2) from exc

    console = ui.make_console(no_color=no_color, quiet=g.quiet)
    started = time.monotonic()
    try:
        plan = prepare_targets(
            paths,
            backend_path,
            scan_all=scan_all,
            infra=infra,
            scan_backend=scan_backend,
        )
        payload = build_payload(plan, env, pipeline_id="cli-dashboard")
        response = asyncio.run(
            _post_scan(resolved_ace, payload, timeout, verbose=g.verbose)
        )
        try:
            suppressions = load_suppressions()
        except ConfigError as exc:
            click.echo(f"Warning: {exc}", err=True)
            suppressions = []
        result = build_scan_result(
            response,
            target=plan.target,
            files_scanned=plan.files_scanned,
            duration_s=time.monotonic() - started,
            environment=env,
            suppressions=suppressions,
        )
    except NoArtifactsError as exc:
        click.echo(str(exc), err=True)
        raise SystemExit(1) from exc
    except ScanServiceError as exc:
        click.echo(str(exc), err=True)
        raise SystemExit(1) from exc

    if output == "json":
        click.echo(json.dumps(to_json_dict(result), indent=2))
    elif g.quiet:
        ui.render_quiet(console, result)
    else:
        ui.render_dashboard(
            console,
            result,
            version=_version(),
        )
