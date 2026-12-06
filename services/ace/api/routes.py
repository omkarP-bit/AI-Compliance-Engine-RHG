import asyncio
import base64
import copy
import os
import time
import uuid
from typing import Optional

from common.storage import ActivityRecord, get_storage_backend
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ace.api.websocket import publish_event
from ace.engine.opa_client import OPAClient
from ace.metrics.prometheus import (
    track_active_scans,
    track_compliance_score,
    track_mutation,
    track_opa_health,
    track_scan,
)
from ace.notifier.mutation_notifier import MutationEvent, MutationNotifier
from ace.parsers.docker_compose import DockerComposeParser
from ace.parsers.dockerfile import DockerfileParser
from ace.parsers.github_actions import GitHubActionsParser
from ace.parsers.helm import HelmParser
from ace.parsers.kubernetes import KubernetesParser
from ace.parsers.source_code_parser import SourceCodeParser
from ace.parsers.terraform import TerraformParser
from ace.scanners.api_regex_scanner import APIFindingsScanner
from ace.scoring.risk_scorer import score_findings

router = APIRouter(prefix="/ace", tags=["ACE"])
opa = OPAClient(opa_url=os.environ.get("OPA_URL", "http://localhost:8181"))
notifier = MutationNotifier()
_storage = get_storage_backend()

PARSERS = [
    GitHubActionsParser(),
    DockerComposeParser(),
    HelmParser(),
    KubernetesParser(),
    TerraformParser(),
    DockerfileParser(),
    SourceCodeParser(),
]
POLICY_MAP = {
    "kubernetes": "ace/cis/kubernetes",
    "terraform": "ace/cis/terraform",
    "dockerfile": "ace/cis/docker",
    "helm": "ace/cis/kubernetes",
    "docker_compose": "ace/cis/docker_compose",
    "github_actions": "ace/gha/security",
    "nist": "ace/nist",
    "source_code": "ace/api/security",
}


class ArtifactInput(BaseModel):
    type: str
    name: str
    content: str


class BackendFile(BaseModel):
    language: str = "unknown"
    filename: str
    content: str


class ScanRequest(BaseModel):
    pipeline_id: str
    environment: str = "production"
    artifacts: list[ArtifactInput]
    policy_bundles: list[str] = ["cis-kubernetes@v1.8"]
    backend_source: list[BackendFile] = []
    api_min_severity: Optional[str] = None


class ScanResponse(BaseModel):
    scan_id: str
    pipeline_id: str
    risk_score: float
    overall_severity: str
    findings: list[dict]
    backend_scan: dict = {}


class MutateRequest(BaseModel):
    artifact_type: str
    artifact: dict
    finding_ids: list[str]


class MutateResponse(BaseModel):
    patches: list[dict]
    patch_count: int
    before_snapshot: dict
    after_snapshot: dict


class ScanAndMutateResponse(BaseModel):
    scan_id: str
    pipeline_id: str
    risk_score: float
    overall_severity: str
    findings: list[dict]
    patches: list[dict]
    patch_count: int
    mutations_applied: list[str]
    before_snapshot: list[dict]


@router.post("/scan", response_model=ScanResponse)
async def scan(request: ScanRequest):
    start = time.time()
    opa_up = await opa.health()
    track_opa_health(opa_up)
    if not opa_up:
        raise HTTPException(503, "OPA policy engine unavailable")

    track_active_scans(1)
    try:
        api_scanner = APIFindingsScanner(min_severity=request.api_min_severity or os.getenv("API_MIN_SEVERITY", "INFO"))
        # OPA evaluations are independent per artifact. Run them concurrently
        # (bounded) so a release with many manifests does not pay the OPA round
        # trip once per file in series. ``gather`` preserves request order.
        semaphore = asyncio.Semaphore(int(os.environ.get("ACE_SCAN_CONCURRENCY", "10")))

        async def scan_artifact(artifact: ArtifactInput) -> list[dict]:
            raw_content = base64.b64decode(artifact.content).decode()
            parser = next((p for p in PARSERS if p.supports(artifact.name)), None)
            if not parser:
                return []
            normalized = parser.parse(raw_content, artifact.name)
            policy_path = POLICY_MAP.get(normalized.artifact_type, "ace/cis/kubernetes")
            async with semaphore:
                try:
                    findings = await opa.evaluate_deny(policy_path, normalized.raw)
                except Exception:
                    findings = []
            for f in findings:
                f["artifact"] = artifact.name
                if "file" not in f:
                    f["file"] = artifact.name
            result = list(findings)
            if normalized.artifact_type == "source_code":
                result.extend(
                    api_scanner.scan(
                        raw_content,
                        artifact.name,
                        normalized.raw.get("language", "unknown"),
                    )
                )
            return result

        per_artifact = await asyncio.gather(
            *(scan_artifact(artifact) for artifact in request.artifacts)
        )
        all_findings = [finding for findings in per_artifact for finding in findings]

        risk = score_findings(all_findings, request.environment)
        # ``risk.score`` is higher-is-worse; the dashboard's "Compliance score"
        # gauge is higher-is-better, so invert it onto the same 0-10 scale.
        track_compliance_score(request.environment, round(10.0 - risk.score, 2))
        backend_scan = {}
        if request.backend_source:
            from ace.backend_scanner.extractor import BackendExtractor

            profile = BackendExtractor().extract(
                [b.model_dump() for b in request.backend_source]
            )
            backend_scan = {
                "language": profile.language,
                "port_bindings": profile.port_bindings,
                "env_vars_used": profile.env_vars_used,
                "routes": profile.routes,
                "frameworks": profile.frameworks,
            }

        duration = time.time() - start
        outcome = "block" if risk.severity.value in ("CRITICAL", "HIGH") else "allow"
        track_scan(request.environment, outcome, duration, all_findings)
        try:
            _storage.record_activity(
                ActivityRecord(
                    event_type="scan",
                    scan_id="",
                    repo=None,
                    branch=None,
                    environment=request.environment,
                    overall_severity=risk.severity.value,
                    findings_count=len(all_findings),
                    mutations_applied=0,
                    gate_decision=None,
                    triggered_by="api",
                    artifact_count=len(request.artifacts),
                )
            )
        except Exception:
            pass
        await publish_event("scan.completed", {
            "scan_id": "",
            "pipeline_id": request.pipeline_id,
            "environment": request.environment,
            "risk_score": risk.score,
            "overall_severity": risk.severity.value,
            "finding_count": len(all_findings),
        })
        return ScanResponse(
            scan_id=str(uuid.uuid4()),
            pipeline_id=request.pipeline_id,
            risk_score=risk.score,
            overall_severity=risk.severity.value,
            findings=all_findings,
            backend_scan=backend_scan,
        )
    finally:
        track_active_scans(-1)


@router.post("/mutate", response_model=MutateResponse)
async def mutate(request: MutateRequest):
    if request.artifact_type == "kubernetes":
        artifact = _normalize_kubernetes(request.artifact)
    else:
        artifact = request.artifact
    policy_path = POLICY_MAP.get(request.artifact_type, "ace/cis/kubernetes")
    patches = await opa.evaluate_patch(policy_path, artifact)
    await publish_event("mutation.applied", {
        "artifact": request.artifact_type,
        "patch_count": len(patches),
        "finding_ids": request.finding_ids,
    })
    return MutateResponse(
        patches=patches,
        patch_count=len(patches),
        before_snapshot=copy.deepcopy(request.artifact),
        after_snapshot=artifact,
    )


def _normalize_kubernetes(raw: dict) -> dict:
    kind = raw.get("kind", "")
    spec = dict(raw.get("spec", {}))
    if kind in ("Deployment", "DaemonSet", "StatefulSet", "CronJob", "Job"):
        template_spec = spec.get("template", {}).get("spec", {})
        spec["containers"] = template_spec.get("containers", [])
        spec["initContainers"] = template_spec.get("initContainers", [])
        spec["hostNetwork"] = template_spec.get("hostNetwork", False)
        spec["hostPID"] = template_spec.get("hostPID", False)
    return {"apiVersion": raw.get("apiVersion"), "kind": kind, "metadata": raw.get("metadata", {}), "spec": spec}


@router.post("/scan-and-mutate", response_model=ScanAndMutateResponse)
async def scan_and_mutate(request: ScanRequest):
    start = time.time()
    scan_result = await scan(request)
    all_patches = []
    all_mutations = []
    before_snapshot = [a.model_dump() for a in request.artifacts]

    for artifact in request.artifacts:
        raw_content = base64.b64decode(artifact.content).decode()
        parser = next((p for p in PARSERS if p.supports(artifact.name)), None)
        if not parser:
            continue
        normalized = parser.parse(raw_content, artifact.name)
        policy_path = POLICY_MAP.get(normalized.artifact_type, "ace/cis/kubernetes")
        try:
            patches = await opa.evaluate_patch(policy_path, normalized.raw)
        except Exception:
            patches = []
        for p in patches:
            p["artifact"] = artifact.name
        all_patches.extend(patches)

    for patch in all_patches:
        all_mutations.append(
            f"{patch.get('op', 'unknown')} {patch.get('path', '')} -> {patch.get('value', 'N/A')}"
        )

    duration = time.time() - start
    track_scan(request.environment, "patched", duration, scan_result.findings)
    try:
        if all_patches:
            track_mutation("applied")
        else:
            track_mutation("skipped")
    except Exception:
        pass
    await publish_event("scan.completed", {
        "scan_id": scan_result.scan_id,
        "pipeline_id": scan_result.pipeline_id,
        "environment": request.environment,
        "risk_score": scan_result.risk_score,
        "overall_severity": scan_result.overall_severity,
        "finding_count": len(scan_result.findings),
    })
    await publish_event("mutation.applied", {
        "patch_count": len(all_patches),
        "mutations_applied": len(all_mutations),
    })

    return ScanAndMutateResponse(
        scan_id=scan_result.scan_id,
        pipeline_id=scan_result.pipeline_id,
        risk_score=scan_result.risk_score,
        overall_severity=scan_result.overall_severity,
        findings=scan_result.findings,
        patches=all_patches,
        patch_count=len(all_patches),
        mutations_applied=all_mutations,
        before_snapshot=before_snapshot,
    )


class NotifyMutationRequest(BaseModel):
    pipeline_id: str
    repo: str
    branch: str = "main"
    environment: str = "production"
    finding: dict = {}
    patches: list[dict] = []
    compatibility_verdict: str = "SKIPPED"
    diff_url: str = ""
    review_url: str = ""


@router.post("/notify-mutation")
async def notify_mutation(req: NotifyMutationRequest):
    dashboard = os.environ.get("DASHBOARD_URL", "")
    event = MutationEvent(
        pipeline_id=req.pipeline_id,
        repo=req.repo,
        branch=req.branch,
        environment=req.environment,
        rule_id=req.finding.get("rule_id", "UNKNOWN"),
        rule_severity=req.finding.get("severity", "HIGH"),
        rule_description=req.finding.get("message", ""),
        artifact_name=req.finding.get("artifact", ""),
        patches=req.patches,
        compatibility_verdict=req.compatibility_verdict,
        diff_url=req.diff_url or f"{dashboard}/diff/{req.pipeline_id}",
        review_url=req.review_url or f"{dashboard}/review/{req.pipeline_id}",
    )
    await publish_event("ops.notified", {
        "pipeline_id": req.pipeline_id,
        "rule_id": event.rule_id,
        "artifact": event.artifact_name,
        "compatibility": event.compatibility_verdict,
    })
    results = await notifier.notify(event)
    # ``results`` is non-empty whenever the severity threshold was met, but an
    # empty/false channel result means nothing was actually delivered. Report
    # delivery, not an attempted send, so ``ops_notified`` stays truthful when
    # no Slack/email integration is configured.
    return {"notified": any(results.values()), "channels": results}
