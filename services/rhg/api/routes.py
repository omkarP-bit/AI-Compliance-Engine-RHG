import asyncio
import os
from typing import Annotated

import httpx
from ace.alerts.router import AlertPayload, AlertSeverity, build_alert_router
from common.observability import get_report_url
from common.storage import ActivityRecord, get_storage_backend
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel

from rhg.gate.evaluator import GateEvaluator

router = APIRouter(prefix="/rhg", tags=["RHG"])
gate = GateEvaluator(
    block_on=os.environ.get("BLOCK_ON_SEVERITY", "HIGH"),
    max_mutation_retries=int(os.environ.get("MAX_MUTATION_RETRIES", "3")),
)
ACE_URL = os.environ.get("ACE_URL", "http://localhost:8000").rstrip("/")
alert_router = build_alert_router()
_storage = get_storage_backend()

_ACE_TIMEOUT_SECONDS = float(os.environ.get("ACE_REQUEST_TIMEOUT_SECONDS", "60"))
_ace_client: httpx.AsyncClient | None = None
_ace_client_loop_id: int | None = None


def _get_ace_client() -> httpx.AsyncClient:
    """Return a process-wide pooled client for ACE calls.

    Creating a client per request throws away keep-alive connections and forces
    a new TLS handshake on every gate run. Lambda keeps this module alive across
    warm invocations, so the pool survives request boundaries there as well.
    The loop check keeps the singleton safe under test event loops.
    """
    global _ace_client, _ace_client_loop_id
    loop_id = id(asyncio.get_running_loop())
    if _ace_client is None or _ace_client.is_closed or _ace_client_loop_id != loop_id:
        _ace_client = httpx.AsyncClient(
            timeout=httpx.Timeout(_ACE_TIMEOUT_SECONDS),
            limits=httpx.Limits(
                max_connections=int(os.environ.get("ACE_MAX_CONNECTIONS", "100")),
                max_keepalive_connections=int(os.environ.get("ACE_MAX_KEEPALIVE", "20")),
            ),
            headers={"user-agent": "ace-rhg/2.0"},
        )
        _ace_client_loop_id = loop_id
    return _ace_client


async def get_ace_client() -> httpx.AsyncClient:
    return _get_ace_client()


async def close_ace_client() -> None:
    global _ace_client, _ace_client_loop_id
    client, _ace_client = _ace_client, None
    _ace_client_loop_id = None
    if client is not None and not client.is_closed:
        await client.aclose()


def _dispatch_alert(background_tasks: BackgroundTasks, payload: AlertPayload) -> None:
    background_tasks.add_task(alert_router.dispatch, payload)


class ArtifactInput(BaseModel):
    type: str
    name: str
    content: str


class BackendFile(BaseModel):
    language: str = "unknown"
    filename: str
    content: str


class SubmitRequest(BaseModel):
    pipeline_id: str
    repo: str = "unknown/repo"
    branch: str = "main"
    environment: str = "production"
    artifacts: list[ArtifactInput]
    backend_source: list[BackendFile] = []


class PatchedArtifact(BaseModel):
    name: str
    content: str
    patches_applied: list[str]


class SubmitResponse(BaseModel):
    decision: str
    pipeline_id: str
    scan_id: str
    mutations_applied: int
    mutator_retries: int
    compatibility_verdict: str
    ops_notified: bool
    blocking_findings: list[dict]
    patched_artifacts: list[PatchedArtifact]
    report_url: str


_VERDICT_RANK = {"INCOMPATIBLE": 3, "NEEDS_REVIEW": 2, "COMPATIBLE": 1, "SKIPPED": 0}


def _pick_verdict(new: str, current: str) -> str:
    """Pick the more serious verdict. INCOMPATIBLE > NEEDS_REVIEW > COMPATIBLE > SKIPPED."""
    return new if _VERDICT_RANK.get(new, 0) > _VERDICT_RANK.get(current, 0) else current


def _finding_key(finding: dict) -> str:
    return "|".join(
        str(finding.get(key, ""))
        for key in ("rule_id", "artifact", "message", "escalation_reason")
    )


def _merge_escalations(target: list[dict], new: list[dict]) -> None:
    seen = {_finding_key(finding) for finding in target}
    for finding in new:
        key = _finding_key(finding)
        if key not in seen:
            target.append(finding)
            seen.add(key)


def _merge_patched_artifact(patched_by_name: dict[str, PatchedArtifact], plan: dict) -> None:
    name = plan.get("name", "")
    content = plan.get("content", "")
    patches = list(plan.get("patches_applied", []))
    existing = patched_by_name.get(name)
    if existing is None:
        patched_by_name[name] = PatchedArtifact(
            name=name,
            content=content,
            patches_applied=patches,
        )
        return
    if content:
        existing.content = content
    existing.patches_applied.extend(patches)


async def _evaluate_release(
    client: httpx.AsyncClient,
    request: SubmitRequest,
    artifacts: list[dict],
) -> dict:
    """Call ACE's batch release endpoint once for the current artifact set."""
    payload = request.model_dump()
    payload["artifacts"] = artifacts
    payload["notify_mutations"] = True
    payload["rescan"] = True

    try:
        response = await client.post(f"{ACE_URL}/ace/evaluate-release", json=payload)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"ACE release evaluation failed: {exc}") from exc

    if response.status_code != 200:
        raise HTTPException(
            502,
            f"ACE release evaluation failed (HTTP {response.status_code})",
        )
    return response.json()


@router.post("/submit", response_model=SubmitResponse)
async def submit(
    request: SubmitRequest,
    ace_client: Annotated[httpx.AsyncClient, Depends(get_ace_client)],
    background_tasks: BackgroundTasks,
) -> SubmitResponse:
    # Keep the current artifact bodies so a retry evaluates the already-patched
    # manifests instead of starting over from the originals.
    current_artifacts = [artifact.model_dump() for artifact in request.artifacts]
    evaluation = await _evaluate_release(ace_client, request, current_artifacts)

    total_mutations = 0
    retry_count = 0
    compatibility_verdict = "SKIPPED"
    ops_notified = False
    escalated_findings: list[dict] = []
    patched_by_name: dict[str, PatchedArtifact] = {}
    final_scan = evaluation.get("scan", {})

    while True:
        plans = evaluation.get("plans", [])
        applied_plans = [plan for plan in plans if plan.get("applied")]

        total_mutations += sum(
            len(plan.get("patches_applied", [])) for plan in applied_plans
        )
        compatibility_verdict = _pick_verdict(
            evaluation.get("compatibility_verdict", "SKIPPED"),
            compatibility_verdict,
        )
        ops_notified = ops_notified or bool(evaluation.get("ops_notified"))
        _merge_escalations(
            escalated_findings,
            list(evaluation.get("escalated_findings", [])),
        )

        for plan in applied_plans:
            _merge_patched_artifact(patched_by_name, plan)
            for artifact in current_artifacts:
                if artifact.get("name") == plan.get("name") and plan.get("content"):
                    artifact["content"] = plan["content"]
                    artifact["type"] = plan.get("artifact_type", artifact.get("type"))

        post_scan = evaluation.get("post_scan")
        if not post_scan:
            final_scan = evaluation.get("scan", {})
            break

        final_scan = post_scan
        pre_findings = evaluation.get("scan", {}).get("findings", [])
        post_findings = post_scan.get("findings", [])

        if not gate.should_retry_mutation(retry_count, pre_findings, post_findings):
            break
        if not any(finding.get("patchable") for finding in post_findings):
            break

        retry_count += 1
        evaluation = await _evaluate_release(ace_client, request, current_artifacts)

    findings = final_scan.get("findings", [])
    # ``final_scan`` already contains every finding from the post-mutation
    # scan, including non-patchable ones. Only escalations are additional.
    all_findings_post = list(findings) + escalated_findings
    risk_score = final_scan.get("risk_score", 0.0)
    overall_severity = final_scan.get("overall_severity", "INFO")

    gate_result = gate.evaluate(
        findings=all_findings_post,
        risk_score=risk_score,
        overall_severity=overall_severity,
        mutations_applied=total_mutations,
    )

    report_url = get_report_url()

    try:
        from ace.metrics.prometheus import track_gate_decision

        track_gate_decision(gate_result.decision.value, request.environment)
    except Exception:
        pass
    try:
        _storage.record_activity(
            ActivityRecord(
                event_type="gate.decision",
                scan_id=final_scan.get("scan_id"),
                repo=request.repo,
                branch=request.branch,
                environment=request.environment,
                overall_severity=overall_severity,
                findings_count=len(all_findings_post),
                mutations_applied=total_mutations,
                gate_decision=gate_result.decision.value,
                triggered_by="ci",
                artifact_count=len(request.artifacts),
            )
        )
    except Exception:
        pass
    _dispatch_alert(
        background_tasks,
        AlertPayload(
            event_type="gate.decision",
            pipeline_id=request.pipeline_id,
            repo=request.repo,
            environment=request.environment,
            severity=AlertSeverity[overall_severity],
            findings_count=len(all_findings_post),
            blocking_rules=[f.get("rule_id", "?") for f in gate_result.blocking_findings],
            decision=gate_result.decision.value,
            report_url=report_url,
            mutation_count=total_mutations,
            escalation_reason="; ".join(
                f.get("message", "") for f in gate_result.blocking_findings
            ),
        ),
    )

    return SubmitResponse(
        decision=gate_result.decision.value,
        pipeline_id=request.pipeline_id,
        scan_id=final_scan.get("scan_id", ""),
        mutations_applied=total_mutations,
        mutator_retries=retry_count,
        compatibility_verdict=compatibility_verdict,
        ops_notified=ops_notified,
        blocking_findings=[
            {
                "rule_id": f.get("rule_id", "?"),
                "severity": f.get("severity", "?"),
                "message": f.get("message", ""),
                "artifact": f.get("artifact", ""),
            }
            for f in gate_result.blocking_findings
        ],
        patched_artifacts=list(patched_by_name.values()),
        report_url=report_url,
    )


@router.get("/health")
async def health():
    return {"status": "ok", "service": "rhg"}
