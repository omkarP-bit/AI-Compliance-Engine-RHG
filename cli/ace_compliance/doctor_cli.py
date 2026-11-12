"""``ace doctor`` — check endpoints, credentials and local configuration."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path

import click
import httpx

from ace_compliance import ui
from ace_compliance.config import (
    EndpointError,
    resolve_ace_url,
    resolve_profile,
    resolve_rhg_url,
)
from ace_compliance.config_file import find_config_path, validate_config
from ace_compliance.helpers import PROFILE_CHOICES, pick


def _version() -> str:
    try:
        return _pkg_version("ace-compliance")
    except PackageNotFoundError:
        return "0.0.0+unknown"


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    hint: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _probe(url: str, timeout: float) -> tuple[bool, str]:
    """GET ``url`` and report reachability; patched in tests."""
    try:
        response = httpx.get(url, timeout=timeout)
    except httpx.HTTPError as exc:
        return False, f"unreachable ({type(exc).__name__})"
    return response.status_code == 200, f"HTTP {response.status_code}"


def _credential_check() -> Check:
    if os.environ.get("ACE_API_KEY"):
        return Check("API key", True, "ACE_API_KEY is set")
    path = Path.home() / ".config" / "ace" / "credentials.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            if data.get("api_key"):
                return Check("API key", True, f"credentials file ({path})")
        except (OSError, ValueError):
            return Check(
                "API key",
                False,
                f"could not read {path}",
                "Re-run `ace auth login --api-key ...`.",
            )
    return Check(
        "API key",
        False,
        "not configured",
        "Run `ace auth login --api-key ...` or set ACE_API_KEY.",
    )


def _config_check() -> Check:
    path = find_config_path()
    if path is None:
        return Check(".ace.yml", True, "not present (optional)")
    problems = validate_config(path)
    if problems:
        return Check(
            ".ace.yml",
            False,
            "; ".join(problems),
            "Fix the file or delete it; see the README for the format.",
        )
    return Check(".ace.yml", True, str(path))


@click.command(name="doctor")
@click.option("--profile", type=click.Choice(PROFILE_CHOICES), default=None,
              envvar="ACE_PROFILE", help="Deployment profile (overrides the group default)")
@click.option("--ace-url", default=None, help="ACE service URL (overrides the profile)")
@click.option("--rhg-url", default=None, help="RHG service URL (overrides the profile)")
@click.option("--timeout", type=float, default=None,
              help="Health-check timeout in seconds (default 3)")
@click.option("--output", type=click.Choice(["text", "json"]), default=None,
              help="Output format (overrides the group default)")
@click.option("--no-color", is_flag=True, default=False,
              help="Disable color (NO_COLOR is also respected)")
@click.pass_context
def doctor(ctx, profile, ace_url, rhg_url, timeout, output, no_color):
    """Check ACE/RHG services, credentials, and .ace.yml."""
    g = ctx.obj
    output = pick(output, g.output, default="text")
    timeout = pick(timeout, g.timeout, default=3.0)
    checks: list[Check] = [_config_check()]

    resolved_profile = pick(profile, g.profile)
    try:
        profile_name = resolve_profile(resolved_profile)
        checks.append(Check("profile", True, profile_name))
    except EndpointError as exc:
        checks.append(
            Check("profile", False, str(exc), "Use --profile local, cloud, or auto.")
        )
        profile_name = None

    for label, resolver, override in (
        ("ACE URL", resolve_ace_url, pick(ace_url, g.ace_url)),
        ("RHG URL", resolve_rhg_url, pick(rhg_url, g.rhg_url)),
    ):
        try:
            url = resolver(profile_name, override)
            checks.append(Check(label, True, url))
        except EndpointError as exc:
            checks.append(
                Check(label, False, str(exc), "Set the URL or choose another --profile.")
            )
            continue
        if label == "ACE URL":
            ok, detail = _probe(f"{url}/health", timeout)
            checks.append(
                Check(
                    "ACE service",
                    ok,
                    f"{url} — {detail}",
                    "Start the stack with `docker-compose up -d`.",
                )
            )
        else:
            ok, detail = _probe(f"{url}/health", timeout)
            checks.append(
                Check(
                    "RHG service",
                    ok,
                    f"{url} — {detail}",
                    "Start the stack with `docker-compose up -d`.",
                )
            )

    checks.append(_credential_check())

    console = ui.make_console(no_color=no_color, quiet=g.quiet)
    all_ok = all(check.ok for check in checks)
    if output == "json":
        click.echo(
            json.dumps(
                {"ok": all_ok, "checks": [check.as_dict() for check in checks]},
                indent=2,
            )
        )
    elif g.quiet:
        failed = sum(1 for check in checks if not check.ok)
        click.echo(f"doctor={'ok' if all_ok else 'fail'} failed={failed}")
    else:
        ui.render_doctor(console, checks, version=_version())

    if not all_ok:
        raise SystemExit(1)
