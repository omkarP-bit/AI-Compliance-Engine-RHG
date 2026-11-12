"""CLI entry point for ``ace-compliance``."""

from __future__ import annotations

import asyncio
import json
import time
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

import click
import httpx

from ace_compliance import ui
from ace_compliance.config import EndpointError, resolve_ace_url
from ace_compliance.config_file import ConfigError, load_suppressions
from ace_compliance.helpers import (
    PROFILE_CHOICES,
    SEVERITY_CHOICES,
    GlobalOptions,
    pick,
)
from ace_compliance.models import Severity
from ace_compliance.report import build_scan_result, to_json_dict
from ace_compliance.scan_core import NoArtifactsError, build_payload, prepare_targets


def _package_version() -> str:
    try:
        return _pkg_version("ace-compliance")
    except PackageNotFoundError:
        return "0.0.0+unknown"


class ScanServiceError(RuntimeError):
    """A scan request could not be completed."""


@click.group()
@click.option("--profile", type=click.Choice(PROFILE_CHOICES), default=None,
              envvar="ACE_PROFILE",
              help="Deployment profile: local, cloud, or auto. Default for all commands.")
@click.option("--ace-url", default=None, help="ACE service URL (default for all commands).")
@click.option("--rhg-url", default=None, help="RHG service URL (default for all commands).")
@click.option("--timeout", type=float, default=None,
              help="Request timeout in seconds (default for all commands).")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (default for all commands).")
@click.option("-q", "--quiet", is_flag=True, default=False,
              help="Reduce output to essentials.")
@click.option("-v", "--verbose", is_flag=True, default=False,
              help="Print resolved endpoints and request details to stderr.")
@click.version_option(version=_package_version(), prog_name="ace")
@click.pass_context
def cli(ctx, profile, ace_url, rhg_url, timeout, output, quiet, verbose):
    """ace-compliance — scan infrastructure before it ships."""
    ctx.obj = GlobalOptions(profile, ace_url, rhg_url, timeout, output, quiet, verbose)


def _resolve_ace(g: GlobalOptions, profile, ace_url) -> str:
    try:
        return resolve_ace_url(pick(profile, g.profile), pick(ace_url, g.ace_url))
    except EndpointError as exc:
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(2) from exc


async def _post_scan(
    ace_url: str,
    payload: dict,
    timeout: float,
    *,
    verbose: bool = False,
) -> dict:
    """POST ``/ace/scan``.

    Kept in this module so existing tests (and downstream users) can patch
    ``ace_compliance.cli.httpx.AsyncClient``.
    """
    async with httpx.AsyncClient() as client:
        if verbose:
            click.echo(f"-> POST {ace_url}/ace/scan", err=True)
        try:
            response = await client.post(
                f"{ace_url}/ace/scan",
                json=payload,
                timeout=timeout,
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            detail = exc.response.text[:2000]
            raise ScanServiceError(
                f"Error: {ace_url}/ace/scan returned HTTP "
                f"{exc.response.status_code}\n{detail}"
            ) from exc
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise ScanServiceError(
                f"Error: Cannot connect to ACE service at {ace_url}\n\n"
                "  Make sure the ACE service is running:\n"
                "    docker-compose up -d          # start full stack\n"
                f"    curl {ace_url}/health         # verify it's up"
            ) from exc


@cli.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True))
@click.option("--env", default="production", help="Target environment")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (overrides the group default)")
@click.option("--fail-on", type=click.Choice(
                  ["critical", "high", "medium", "low", "info", "never"],
                  case_sensitive=False),
              default="never", show_default=True,
              help="Exit 1 when an unsuppressed finding is at least this severe")
@click.option("--api-fail-on", type=click.Choice(SEVERITY_CHOICES), default=None)
@click.option("--api-min-severity", type=click.Choice(SEVERITY_CHOICES), default=None)
@click.option("--min-severity", type=click.Choice(
                  ["info", "low", "medium", "high", "critical"],
                  case_sensitive=False),
              default="info", show_default=True,
              help="Only display findings at or above this severity")
@click.option("--group-by", type=click.Choice(["rule", "file", "severity"]),
              default="rule", show_default=True,
              help="How to group the findings tree")
@click.option("--expand", metavar="RULE_ID", default=None,
              help="Show every finding for one rule")
@click.option("--no-color", is_flag=True, default=False,
              help="Disable color (NO_COLOR is also respected)")
@click.option("--backend-path", multiple=True, type=click.Path(exists=True),
              help="Backend source file or directory to analyze (repeatable)")
@click.option("--all", "scan_all", is_flag=True, help="Scan all supported artifacts in current directory")
@click.option("--infra", is_flag=True, help="Scan common infra dirs (k8s, infra, manifests, terraform)")
@click.option("--backend", "scan_backend", is_flag=True, help="Auto-scan common backend dirs (services, src, app, backend)")
@click.option("--profile", type=click.Choice(PROFILE_CHOICES), default=None,
              envvar="ACE_PROFILE", help="Deployment profile (overrides the group default)")
@click.option("--ace-url", default=None, help="ACE service URL (overrides the profile)")
@click.option("--timeout", type=float, default=None, help="Request timeout in seconds")
@click.pass_context
def scan(
    ctx,
    paths,
    env,
    output,
    fail_on,
    api_fail_on,
    api_min_severity,
    min_severity,
    group_by,
    expand,
    no_color,
    backend_path,
    scan_all,
    infra,
    scan_backend,
    profile,
    ace_url,
    timeout,
):
    """Scan one or more artifact files for compliance violations."""
    g = ctx.obj
    output = pick(output, g.output, default="text")
    timeout = pick(timeout, g.timeout, default=30.0)
    ace_url = _resolve_ace(g, profile, ace_url)
    display_severity = Severity.parse(min_severity)
    fail_threshold = None if fail_on.lower() == "never" else Severity.parse(fail_on)

    console = ui.make_console(no_color=no_color, quiet=g.quiet)
    progress = ui.scan_progress(
        console,
        enabled=(output != "json" and not g.quiet),
    )
    task = None
    started = time.monotonic()

    try:
        if progress is not None:
            progress.start()
            task = progress.add_task("Collecting artifacts", total=None)

        plan = prepare_targets(
            paths,
            backend_path,
            scan_all=scan_all,
            infra=infra,
            scan_backend=scan_backend,
        )
        payload = build_payload(
            plan,
            env,
            pipeline_id="cli-scan",
            api_min_severity=api_min_severity or api_fail_on,
        )

        if progress is not None:
            progress.update(task, description="Scanning with ACE")
        payload = asyncio.run(_post_scan(ace_url, payload, timeout, verbose=g.verbose))

        if progress is not None:
            progress.update(task, description="Scoring")
        try:
            suppressions = load_suppressions()
        except ConfigError as exc:
            click.echo(f"Warning: {exc}", err=True)
            suppressions = []

        result = build_scan_result(
            payload,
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
    finally:
        if progress is not None:
            progress.stop()

    if output == "json":
        click.echo(json.dumps(to_json_dict(result), indent=2))
    elif g.quiet:
        ui.render_quiet(console, result)
    else:
        ui.render_report(
            console,
            result,
            display_severity,
            group_by=group_by,
            expand=expand,
            version=_package_version(),
        )

    if (
        fail_threshold is not None
        and result.findings
        and result.max_severity >= fail_threshold
    ):
        raise SystemExit(1)


@cli.command(name="init")
@click.pass_context
def init_cmd(ctx):
    """Quick setup guide for new orgs and repos."""
    click.echo("ACE Setup Guide")
    click.echo("================")
    click.echo("")
    click.echo("1) Admin: Create org/project and generate API key")
    click.echo("   ace create-org <org> [--name ...]")
    click.echo("   ace add-repo <org> <project> [--repo owner/repo]")
    click.echo("   ace gen-key <org> <project> [--scopes scan,submit]")
    click.echo("")
    click.echo("2) Use API key")
    click.echo("   ace login --api-key ace_sk_... [--org <org>]")
    click.echo("   ace whoami")
    click.echo("")
    click.echo("3) Check your setup")
    click.echo("   ace doctor")
    click.echo("")
    click.echo("4) Run a scan")
    click.echo("   ace scan ./k8s --profile local")
    click.echo("   ace scan --backend")
    click.echo("   ace dashboard")
    click.echo("")
    click.echo("5) Run the release gate")
    click.echo("   ace submit ./k8s --repo owner/repo --branch main --env prod --fail-on high")
    click.echo("")
    click.echo("6) View history")
    click.echo("   ace history --limit 10")


# Command modules are imported after the group is defined so their decorators
# can safely import shared helpers from this module.
from ace_compliance.admin_cli import (  # noqa: E402
    add_repo_alias,
    admin,
    create_org_alias,
    gen_key_alias,
)
from ace_compliance.agent_cli import agent  # noqa: E402
from ace_compliance.auth_cli import (  # noqa: E402
    auth,
    login_alias,
    logout_alias,
    whoami_alias,
)
from ace_compliance.dashboard_cli import dashboard  # noqa: E402
from ace_compliance.doctor_cli import doctor  # noqa: E402
from ace_compliance.explain_cli import explain  # noqa: E402
from ace_compliance.history_cli import history  # noqa: E402
from ace_compliance.ignore_cli import ignore  # noqa: E402
from ace_compliance.service_cli import (  # noqa: E402
    config,
    health,
    mutate,
    scan_and_mutate,
    submit,
)

for _command in (
    agent,
    health,
    config,
    mutate,
    scan_and_mutate,
    submit,
    history,
    auth,
    admin,
    login_alias,
    whoami_alias,
    logout_alias,
    create_org_alias,
    add_repo_alias,
    gen_key_alias,
    dashboard,
    explain,
    doctor,
    ignore,
    init_cmd,
):
    cli.add_command(_command)


if __name__ == "__main__":
    cli()
