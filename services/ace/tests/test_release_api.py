import base64
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from ace.main import app

VULN_YAML = base64.b64encode(
    b"""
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
"""
).decode()

BACKEND_SOURCE = [
    {
        "language": "python",
        "filename": "main.py",
        "content": base64.b64encode(
            b'import os\nDATABASE_URL = os.environ["DATABASE_URL"]\n'
        ).decode(),
    }
]

FINDING = {
    "id": "f-001",
    "rule_id": "CIS-K8S-5.2.1",
    "severity": "HIGH",
    "message": "Privileged container",
    "artifact": "deploy.yaml",
    "patchable": True,
}

PATCH = {
    "op": "replace",
    "path": "/spec/containers/0/securityContext/privileged",
    "value": False,
}


def _body(**overrides):
    body = {
        "pipeline_id": "pipe-release",
        "repo": "org/svc",
        "branch": "main",
        "environment": "production",
        "artifacts": [
            {"type": "kubernetes", "name": "deploy.yaml", "content": VULN_YAML}
        ],
        "backend_source": [],
        "notify_mutations": False,
        "rescan": True,
    }
    body.update(overrides)
    return body


@pytest.mark.asyncio
class TestEvaluateReleaseAPI:
    async def test_returns_scan_plan_and_rescan(self):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=True), \
                 patch("ace.api.routes.opa.evaluate_deny", new_callable=AsyncMock,
                       side_effect=[[FINDING], []]), \
                 patch("ace.api.routes.opa.evaluate_patch", new_callable=AsyncMock,
                       return_value=[dict(PATCH)]):
                resp = await client.post("/ace/evaluate-release", json=_body())

        assert resp.status_code == 200
        data = resp.json()
        assert data["scan"]["findings"] == [FINDING]
        assert data["compatibility_verdict"] == "SKIPPED"
        assert len(data["plans"]) == 1

        plan = data["plans"][0]
        assert plan["name"] == "deploy.yaml"
        assert plan["artifact_type"] == "kubernetes"
        assert plan["applied"] is True
        assert plan["patches"] == [dict(PATCH, artifact="deploy.yaml")]
        assert plan["patches_applied"]
        assert plan["content"]
        assert data["post_scan"]["findings"] == []

    async def test_incompatible_plan_is_not_applied(self):
        incompatible = {
            "compatible": False,
            "verdict": "INCOMPATIBLE",
            "mismatches": [{"detail": "backend binds to 8000"}],
            "agent_reviewed": False,
        }
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=True), \
                 patch("ace.api.routes.opa.evaluate_deny", new_callable=AsyncMock,
                       return_value=[FINDING]), \
                 patch("ace.api.routes.opa.evaluate_patch", new_callable=AsyncMock,
                       return_value=[dict(PATCH)]), \
                 patch("ace.api.compatibility.run_compatibility_check",
                       new_callable=AsyncMock, return_value=incompatible):
                resp = await client.post(
                    "/ace/evaluate-release",
                    json=_body(backend_source=BACKEND_SOURCE),
                )

        assert resp.status_code == 200
        data = resp.json()
        plan = data["plans"][0]
        assert plan["applied"] is False
        assert plan["content"] == ""
        assert data["compatibility_verdict"] == "INCOMPATIBLE"
        assert data["post_scan"] is None
        assert len(data["escalated_findings"]) == 1
        assert data["escalated_findings"][0]["escalation_reason"].startswith("mutation")

    async def test_notifies_once_per_patchable_finding(self):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=True), \
                 patch("ace.api.routes.opa.evaluate_deny", new_callable=AsyncMock,
                       return_value=[FINDING]), \
                 patch("ace.api.routes.opa.evaluate_patch", new_callable=AsyncMock,
                       return_value=[dict(PATCH)]), \
                 patch("ace.api.release_routes.notify_mutation", new_callable=AsyncMock,
                       return_value={"notified": True}) as notify:
                resp = await client.post(
                    "/ace/evaluate-release",
                    json=_body(notify_mutations=True, rescan=False),
                )

        assert resp.status_code == 200
        assert resp.json()["ops_notified"] is True
        assert notify.await_count == 1
        event = notify.await_args.args[0]
        assert event.finding["rule_id"] == "CIS-K8S-5.2.1"
        assert event.patches == [dict(PATCH, artifact="deploy.yaml")]

    async def test_does_not_report_notified_when_no_channel_delivers(self):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=True), \
                 patch("ace.api.routes.opa.evaluate_deny", new_callable=AsyncMock,
                       return_value=[FINDING]), \
                 patch("ace.api.routes.opa.evaluate_patch", new_callable=AsyncMock,
                       return_value=[dict(PATCH)]), \
                 patch("ace.api.release_routes.notify_mutation", new_callable=AsyncMock,
                       return_value={"notified": False, "channels": {"slack": False, "email": False}}):
                resp = await client.post(
                    "/ace/evaluate-release",
                    json=_body(notify_mutations=True, rescan=False),
                )

        assert resp.status_code == 200
        assert resp.json()["ops_notified"] is False

    async def test_skips_patch_evaluation_when_nothing_is_patchable(self):
        finding = {k: v for k, v in FINDING.items() if k != "patchable"}
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=True), \
                 patch("ace.api.routes.opa.evaluate_deny", new_callable=AsyncMock,
                       return_value=[finding]), \
                 patch("ace.api.routes.opa.evaluate_patch", new_callable=AsyncMock) as patch_call:
                resp = await client.post("/ace/evaluate-release", json=_body())

        assert resp.status_code == 200
        data = resp.json()
        assert data["plans"][0]["applied"] is False
        assert data["post_scan"] is None
        patch_call.assert_not_awaited()

    async def test_returns_503_when_opa_is_down(self):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch("ace.api.routes.opa.health", new_callable=AsyncMock, return_value=False):
                resp = await client.post("/ace/evaluate-release", json=_body())

        assert resp.status_code == 503
