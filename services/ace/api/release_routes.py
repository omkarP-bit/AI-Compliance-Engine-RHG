"""Batch release evaluation for the v2 RHG gate.

RHG used to orchestrate the v2 flow as a chain of HTTP calls back into ACE:
one scan, one ``/ace/mutate`` per finding, one compatibility call per artifact,
one notification per finding, then another scan. That is an N+1 round-trip
pattern and the dominant cost on the cloud deployment.

This module exposes a single endpoint that performs the same work inside ACE:

    scan -> plan patches -> compatibility check -> optional rescan/notify

The public ``/ace/scan``, ``/ace/mutate`` and ``/ace/scan-and-mutate`` routes
remain unchanged. RHG calls this batch route so a release costs a constant
number of network calls instead of one per finding.
"""

from __future__ import annotations

import asyncio
import base64
import os
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ace.api.routes import (
    PARSERS,
    POLICY_MAP,
    ArtifactInput,
    NotifyMutationRequest,
    ScanRequest,
    ScanResponse,
    notify_mutation,
    opa,
    scan,
)
from ace.engine.artifact_codec import encode_content
from ace.mutator.patch_engine import PatchEngine

router = APIRouter(prefix="/ace", tags=["ACE"])

_VERDICT_RANK = {"INCOMPATIBLE": 3, "NEEDS_REVIEW": 2, "COMPATIBLE": 1, "SKIPPED": 0}


class ReleasePlanRequest(ScanRequest):
    """Same artifact payload as ``/ace/scan`` plus release metadata."""

    repo: str = "unknown/repo"
    branch: str = "main"
    notify_mutations: bool = False
    rescan: bool = True


class CompatibilityResult(BaseModel):
    compatible: bool = False
    verdict: str = "SKIPPED"
    mismatches: list[dict] = Field(default_factory=list)
    agent_reviewed: bool = False


class PlannedArtifact(BaseModel):
    name: str
    artifact_type: str = "unknown"
    patchable_findings: list[dict] = Field(default_factory=list)
    patches: list[dict] = Field(default_factory=list)
    patches_applied: list[str] = Field(default_factory=list)
    content: str = ""
    applied: bool = False
    compatibility: CompatibilityResult = Field(default_factory=CompatibilityResult)
    escalated_findings: list[dict] = Field(default_factory=list)


class ReleasePlanResponse(BaseModel):
    scan: ScanResponse
    post_scan: ScanResponse | None = None
    plans: list[PlannedArtifact] = Field(default_factory=list)
    patches: list[dict] = Field(default_factory=list)
    compatibility_verdict: str = "SKIPPED"
    escalated_findings: list[dict] = Field(default_factory=list)
    ops_notified: bool = False


def _deduplicate_patches(patches: list[dict]) -> list[dict]:
    seen: set[str] = set()
    result: list[dict] = []
    for patch in patches:
        key = f"{patch.get('op', '')}:{patch.get('path', '')}"
        if key not in seen:
            seen.add(key)
            result.append(patch)
    return result


def _pick_verdict(new: str, current: str) -> str:
    """Return the more serious compatibility verdict."""
    if _VERDICT_RANK.get(new, 0) > _VERDICT_RANK.get(current, 0):
        return new
    return current


async def _compatibility_for(
    request: ReleasePlanRequest,
    backend_scan: dict[str, Any],
    patches: list[dict],
    patched_artifact: dict[str, Any],
) -> CompatibilityResult:
    """Run the compatibility gate in-process (no HTTP hop back into ACE)."""
    if not request.backend_source or not backend_scan:
        return CompatibilityResult(compatible=True, verdict="SKIPPED")

    from ace.api.compatibility import run_compatibility_check

    try:
        result = await run_compatibility_check(
            backend_scan=backend_scan,
            mutations_applied=patches,
            patched_artifact=patched_artifact,
        )
    except Exception:  # noqa: BLE001 - preserve the previous fail-open behaviour
        return CompatibilityResult(compatible=True, verdict="SKIPPED")

    return CompatibilityResult(**result)


async def _notify_applied_plans(
    plans: list[PlannedArtifact],
    request: ReleasePlanRequest,
) -> bool:
    """Notify ops for every finding whose patch was applied.

    Notifications are fanned out concurrently (bounded) instead of one HTTP
    call per finding. The endpoint still reports whether any channel accepted
    an event, matching the old RHG response field.
    """
    events: list[NotifyMutationRequest] = []
    for plan in plans:
        if not plan.applied:
            continue
        for finding in plan.patchable_findings:
            events.append(
                NotifyMutationRequest(
                    pipeline_id=request.pipeline_id,
                    repo=request.repo,
                    branch=request.branch,
                    environment=request.environment,
                    finding=finding,
                    patches=plan.patches,
                    compatibility_verdict=plan.compatibility.verdict,
                )
            )

    if not events:
        return False

    concurrency = int(os.environ.get("ACE_NOTIFY_CONCURRENCY", "5"))
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def send(event: NotifyMutationRequest) -> bool:
        async with semaphore:
            try:
                result = await notify_mutation(event)
                return bool(result.get("notified"))
            except Exception:  # noqa: BLE001 - notification failure is non-fatal
                return False

    results = await asyncio.gather(*(send(event) for event in events))
    return any(results)


def _rescan_request(
    request: ReleasePlanRequest,
    plans: list[PlannedArtifact],
) -> ScanRequest:
    patched_by_name = {plan.name: plan for plan in plans if plan.applied and plan.content}
    artifacts = []
    for artifact in request.artifacts:
        plan = patched_by_name.get(artifact.name)
        if plan is not None:
            artifacts.append(
                ArtifactInput(
                    type=plan.artifact_type or artifact.type,
                    name=artifact.name,
                    content=plan.content,
                )
            )
        else:
            artifacts.append(artifact)

    return ScanRequest(
        pipeline_id=request.pipeline_id,
        environment=request.environment,
        artifacts=artifacts,
        policy_bundles=request.policy_bundles,
        backend_source=request.backend_source,
        api_min_severity=request.api_min_severity,
    )


@router.post("/evaluate-release", response_model=ReleasePlanResponse)
async def evaluate_release(request: ReleasePlanRequest) -> ReleasePlanResponse:
    """Scan, plan remediation, check compatibility, rescan and notify once.

    The response is intentionally self-contained: RHG only needs the initial
    scan, the per-artifact plans and the post-patch scan to make its gate
    decision.
    """
    scan_result = await scan(request)
    plans: list[PlannedArtifact] = []

    for artifact in request.artifacts:
        raw_content = base64.b64decode(artifact.content).decode()
        parser = next((p for p in PARSERS if p.supports(artifact.name)), None)
        if parser is None:
            continue

        normalized = parser.parse(raw_content, artifact.name)
        patchable = [
            finding
            for finding in scan_result.findings
            if finding.get("artifact") == artifact.name and finding.get("patchable")
        ]
        plan = PlannedArtifact(
            name=artifact.name,
            artifact_type=normalized.artifact_type,
            patchable_findings=patchable,
        )

        if patchable:
            policy_path = POLICY_MAP.get(normalized.artifact_type, "ace/cis/kubernetes")
            try:
                raw_patches = await opa.evaluate_patch(policy_path, normalized.raw)
            except Exception:  # noqa: BLE001 - a failed patch evaluation is non-fatal
                raw_patches = []

            for patch in raw_patches:
                patch["artifact"] = artifact.name
            plan.patches = _deduplicate_patches(raw_patches)

            if plan.patches:
                patched, applied = PatchEngine.apply_patches(normalized.raw, plan.patches)
                plan.patches_applied = applied
                plan.compatibility = await _compatibility_for(
                    request,
                    scan_result.backend_scan,
                    plan.patches,
                    patched,
                )

                if plan.compatibility.verdict == "INCOMPATIBLE":
                    plan.applied = False
                    plan.escalated_findings = [
                        {
                            **finding,
                            "compat_mismatches": plan.compatibility.mismatches,
                            "escalation_reason": "mutation incompatible with backend",
                        }
                        for finding in patchable
                    ]
                else:
                    plan.applied = True
                    plan.content = encode_content(patched, normalized.artifact_type)

        plans.append(plan)

    applied_plans = [plan for plan in plans if plan.applied]
    compatibility_verdict = "SKIPPED"
    for plan in plans:
        compatibility_verdict = _pick_verdict(
            plan.compatibility.verdict, compatibility_verdict
        )

    escalated_findings = [
        finding for plan in plans for finding in plan.escalated_findings
    ]
    all_patches = [patch for plan in applied_plans for patch in plan.patches]

    ops_notified = False
    if request.notify_mutations:
        ops_notified = await _notify_applied_plans(applied_plans, request)

    post_scan = None
    if request.rescan and applied_plans:
        post_scan = await scan(_rescan_request(request, applied_plans))

    return ReleasePlanResponse(
        scan=scan_result,
        post_scan=post_scan,
        plans=plans,
        patches=all_patches,
        compatibility_verdict=compatibility_verdict,
        escalated_findings=escalated_findings,
        ops_notified=ops_notified,
    )
