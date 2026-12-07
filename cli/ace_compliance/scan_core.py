"""Shared scan preparation (no printing, no HTTP)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from ace_compliance.helpers import (
    collect_artifacts,
    collect_source_artifacts,
    discover_infra_paths,
    resolve_backend_roots,
)


class NoArtifactsError(RuntimeError):
    """No scannable files were found for the requested mode."""


@dataclass(frozen=True)
class TargetPlan:
    artifacts: list[dict]
    backend_paths: list[str]
    target: str
    files_scanned: int


def prepare_targets(
    paths: Sequence[str],
    backend_path: Sequence[str] = (),
    *,
    scan_all: bool = False,
    infra: bool = False,
    scan_backend: bool = False,
) -> TargetPlan:
    """Resolve paths exactly like ``ace scan`` and collect artifacts."""
    backend_paths = list(backend_path)
    scan_paths = list(paths)

    if scan_all and not scan_paths:
        scan_paths = ["."]
    if infra and not scan_paths:
        scan_paths = discover_infra_paths()
        if not scan_paths:
            raise NoArtifactsError(
                "No infra artifacts found (k8s, infra, manifests, terraform, helm, "
                "charts, or root Dockerfile/compose/YAML files)."
            )

    backend_only = scan_backend and not infra and not scan_all
    if scan_backend:
        for path in resolve_backend_roots(list(backend_path), list(paths)):
            if path not in backend_paths:
                backend_paths.append(path)
        if backend_only:
            scan_paths = []

    # --all means "everything supported under the target": infra artifacts plus
    # source code. This matters in source-only dirs (e.g. a Java module) where
    # infra discovery alone would find nothing.
    if scan_all:
        for path in (scan_paths or ["."]):
            if path not in backend_paths:
                backend_paths.append(path)

    if not scan_paths:
        scan_paths = [] if backend_only else ["."]

    artifacts = collect_artifacts(scan_paths)
    if backend_paths:
        artifacts.extend(collect_source_artifacts(backend_paths))

    # Deduplicate by (type, name, content) so overlapping roots don't double-scan.
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict] = []
    for artifact in artifacts:
        key = (
            str(artifact.get("type", "")),
            str(artifact.get("name", "")),
            str(artifact.get("content", "")),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(artifact)
    artifacts = deduped

    if not artifacts:
        raise NoArtifactsError("No supported artifacts found.")

    target = ", ".join(scan_paths or backend_paths or ["."])
    return TargetPlan(
        artifacts=artifacts,
        backend_paths=backend_paths,
        target=target,
        files_scanned=len(artifacts),
    )


def build_payload(
    plan: TargetPlan,
    environment: str = "production",
    *,
    pipeline_id: str = "cli-scan",
    api_min_severity: str | None = None,
) -> dict:
    payload: dict = {
        "pipeline_id": pipeline_id,
        "environment": environment,
        "artifacts": plan.artifacts,
        "backend_source": _backend_source(plan.backend_paths),
    }
    if api_min_severity:
        payload["api_min_severity"] = api_min_severity
    return payload


def _backend_source(paths: Sequence[str]) -> list[dict]:
    from ace_compliance.helpers import collect_backend

    return collect_backend(paths)
