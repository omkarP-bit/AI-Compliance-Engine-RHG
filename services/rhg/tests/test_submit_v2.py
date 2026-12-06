import base64
from unittest.mock import AsyncMock

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from rhg.api.routes import get_ace_client
from rhg.main import app

VULN_YAML = base64.b64encode(b"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vuln-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: true
""").decode()

DOCKERFILE = base64.b64encode(b"FROM alpine:latest\nUSER root\n").decode()
PATCHED_CONTENT = base64.b64encode(b"kind: Deployment\nspec: {}\n").decode()

BACKEND_SOURCE = [
    {"language": "python", "filename": "main.py",
     "content": base64.b64encode(b'from fastapi import FastAPI\napp = FastAPI()').decode()}
]

FINDING = {
    "id": "f-001",
    "rule_id": "CIS-K8S-5.2.1",
    "severity": "HIGH",
    "message": "Privileged container",
    "artifact": "deploy.yaml",
    "patchable": True,
}

VULN_SCAN = {
    "scan_id": "scan-v2",
    "pipeline_id": "pipe-v2",
    "risk_score": 7.5,
    "overall_severity": "HIGH",
    "findings": [FINDING],
    "backend_scan": {
        "language": "python", "port_bindings": [8000],
        "env_vars_used": ["DATABASE_URL"], "routes": ["/health"],
    },
}

CLEAN_SCAN = {
    "scan_id": "scan-clean",
    "pipeline_id": "pipe-v2",
    "risk_score": 0.0,
    "overall_severity": "INFO",
    "findings": [],
    "backend_scan": {},
}

PATCHES = [
    {"op": "replace", "path": "/spec/containers/0/securityContext/privileged", "value": False},
    {"op": "add", "path": "/spec/containers/0/securityContext/runAsNonRoot", "value": True},
]

APPLIED_PLAN = {
    "name": "deploy.yaml",
    "artifact_type": "kubernetes",
    "patchable_findings": [FINDING],
    "patches": PATCHES,
    "patches_applied": [
        "replace /spec/containers/0/securityContext/privileged -> False",
        "add /spec/containers/0/securityContext/runAsNonRoot = True",
    ],
    "content": PATCHED_CONTENT,
    "applied": True,
    "compatibility": {
        "compatible": True, "verdict": "COMPATIBLE",
        "mismatches": [], "agent_reviewed": False,
    },
    "escalated_findings": [],
}


def _evaluation(
    scan,
    *,
    plans=None,
    post_scan=None,
    compatibility_verdict="SKIPPED",
    escalated_findings=None,
    ops_notified=False,
):
    return {
        "scan": scan,
        "post_scan": post_scan,
        "plans": plans or [],
        "patches": [p for plan in (plans or []) if plan.get("applied") for p in plan.get("patches", [])],
        "compatibility_verdict": compatibility_verdict,
        "escalated_findings": escalated_findings or [],
        "ops_notified": ops_notified,
    }


def _submit_body(backend=True):
    return {
        "pipeline_id": "pipe-v2",
        "repo": "org/svc",
        "branch": "main",
        "environment": "production",
        "artifacts": [{"type": "kubernetes", "name": "deploy.yaml", "content": VULN_YAML}],
        "backend_source": BACKEND_SOURCE if backend else [],
    }


def _mock_client(response, status=200) -> AsyncMock:
    client = AsyncMock(spec=httpx.AsyncClient)
    resp = AsyncMock(spec=httpx.Response)
    resp.status_code = status
    resp.json.return_value = response
    client.post = AsyncMock(return_value=resp)
    return client


def _mock_sequence(responses, statuses=None) -> AsyncMock:
    client = AsyncMock(spec=httpx.AsyncClient)
    statuses = statuses or [200] * len(responses)
    sequence = []
    for data, status in zip(responses, statuses):
        resp = AsyncMock(spec=httpx.Response)
        resp.status_code = status
        resp.json.return_value = data
        sequence.append(resp)
    client.post = AsyncMock(side_effect=sequence)
    return client


@pytest.mark.asyncio
class TestRHGSubmitV2:
    async def test_patched_decision_notifies_ops(self):
        response = _evaluation(
            VULN_SCAN,
            plans=[APPLIED_PLAN],
            post_scan=CLEAN_SCAN,
            compatibility_verdict="COMPATIBLE",
            ops_notified=True,
        )
        client = _mock_client(response)
        app.dependency_overrides[get_ace_client] = lambda: client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body())
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "PATCHED"
        assert data["compatibility_verdict"] == "COMPATIBLE"
        assert data["ops_notified"] is True
        assert data["mutations_applied"] == 2
        assert data["patched_artifacts"][0]["content"] == PATCHED_CONTENT
        assert client.post.await_count == 1
        assert client.post.call_args.args[0].endswith("/ace/evaluate-release")
        assert client.post.call_args.kwargs["json"]["notify_mutations"] is True

    async def test_block_on_incompatible_mutation(self):
        incompatible_plan = {
            **APPLIED_PLAN,
            "applied": False,
            "content": "",
            "patches_applied": [],
            "compatibility": {
                "compatible": False,
                "verdict": "INCOMPATIBLE",
                "mismatches": [{
                    "mutation_path": "/spec/containers/0/ports/0/containerPort",
                    "detail": "Backend binds to 8000 but artifact now exposes 8080",
                }],
                "agent_reviewed": False,
            },
            "escalated_findings": [{
                **FINDING,
                "compat_mismatches": [{"detail": "backend binds to 8000"}],
                "escalation_reason": "mutation incompatible with backend",
            }],
        }
        response = _evaluation(
            VULN_SCAN,
            plans=[incompatible_plan],
            post_scan=None,
            compatibility_verdict="INCOMPATIBLE",
            escalated_findings=incompatible_plan["escalated_findings"],
        )
        client = _mock_client(response)
        app.dependency_overrides[get_ace_client] = lambda: client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body())
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "BLOCK"
        assert data["compatibility_verdict"] == "INCOMPATIBLE"
        assert data["mutations_applied"] == 0
        assert data["ops_notified"] is False
        assert len(data["blocking_findings"]) >= 1

    async def test_skip_compat_without_backend_source(self):
        response = _evaluation(
            VULN_SCAN,
            plans=[APPLIED_PLAN],
            post_scan=CLEAN_SCAN,
            compatibility_verdict="SKIPPED",
            ops_notified=True,
        )
        app.dependency_overrides[get_ace_client] = lambda: _mock_client(response)

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body(backend=False))
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "PATCHED"
        assert data["compatibility_verdict"] == "SKIPPED"
        assert data["ops_notified"] is True

    async def test_allow_on_clean_scan(self):
        app.dependency_overrides[get_ace_client] = lambda: _mock_client(_evaluation(CLEAN_SCAN))

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body())
        finally:
            app.dependency_overrides.clear()

        data = resp.json()
        assert data["decision"] == "ALLOW"
        assert data["compatibility_verdict"] == "SKIPPED"
        assert data["ops_notified"] is False

    async def test_mixed_artifacts_do_not_crash_mutation(self):
        response = _evaluation(
            VULN_SCAN,
            plans=[APPLIED_PLAN],
            post_scan=CLEAN_SCAN,
            compatibility_verdict="COMPATIBLE",
            ops_notified=True,
        )
        app.dependency_overrides[get_ace_client] = lambda: _mock_client(response)
        body = _submit_body()
        body["artifacts"].append(
            {"type": "dockerfile", "name": "Dockerfile", "content": DOCKERFILE}
        )

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=body)
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        assert resp.json()["decision"] == "PATCHED"

    async def test_retries_with_patched_artifacts(self):
        first_scan = {
            **VULN_SCAN,
            "findings": [
                FINDING,
                {**FINDING, "id": "f-002", "rule_id": "CIS-K8S-5.2.2"},
            ],
        }
        remaining_scan = {
            **VULN_SCAN,
            "scan_id": "scan-remaining",
            "findings": [{**FINDING, "id": "f-002", "rule_id": "CIS-K8S-5.2.2"}],
        }
        final_scan = {
            **CLEAN_SCAN,
            "scan_id": "scan-final",
        }
        first = _evaluation(
            first_scan,
            plans=[APPLIED_PLAN],
            post_scan=remaining_scan,
            compatibility_verdict="COMPATIBLE",
            ops_notified=True,
        )
        second = _evaluation(
            remaining_scan,
            plans=[{**APPLIED_PLAN, "patchable_findings": [{**FINDING, "id": "f-002"}]}],
            post_scan=final_scan,
            compatibility_verdict="COMPATIBLE",
            ops_notified=True,
        )
        client = _mock_sequence([first, second])
        app.dependency_overrides[get_ace_client] = lambda: client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body())
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "PATCHED"
        assert data["mutator_retries"] == 1
        assert data["mutations_applied"] == 4
        assert client.post.await_count == 2
        retry_payload = client.post.call_args_list[1].kwargs["json"]
        assert retry_payload["artifacts"][0]["content"] == PATCHED_CONTENT

    async def test_ace_failure_becomes_502(self):
        app.dependency_overrides[get_ace_client] = lambda: _mock_client({}, status=503)

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                resp = await c.post("/rhg/submit", json=_submit_body())
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 502
