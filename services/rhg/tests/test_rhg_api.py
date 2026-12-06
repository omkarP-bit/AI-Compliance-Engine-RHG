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

SAFE_YAML = base64.b64encode(b"""
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: false
        runAsUser: 1000
""").decode()

PATCHED_CONTENT = base64.b64encode(b"kind: Deployment\nspec: {}\n").decode()

MOCK_CLEAN_SCAN_RESPONSE = {
    "scan_id": "scan-456",
    "pipeline_id": "pipe-456",
    "risk_score": 0.5,
    "overall_severity": "INFO",
    "findings": [],
}

MOCK_SCAN_RESPONSE = {
    "scan_id": "scan-123",
    "pipeline_id": "pipe-123",
    "risk_score": 7.5,
    "overall_severity": "HIGH",
    "findings": [
        {"rule_id": "CIS-K8S-5.2.1", "severity": "HIGH", "message": "Privileged container",
         "artifact": "deploy.yaml", "patchable": False}
    ],
}

MOCK_EVALUATION = {
    "scan": MOCK_SCAN_RESPONSE,
    "post_scan": None,
    "plans": [],
    "patches": [],
    "compatibility_verdict": "SKIPPED",
    "escalated_findings": [],
    "ops_notified": False,
}


def create_mock_ace_client(response_data: dict, status: int = 200) -> AsyncMock:
    client = AsyncMock(spec=httpx.AsyncClient)
    resp = AsyncMock(spec=httpx.Response)
    resp.status_code = status
    resp.json.return_value = response_data
    client.post = AsyncMock(return_value=resp)
    return client


@pytest.mark.asyncio
class TestRHGSubmitAPI:
    async def test_submit_returns_allow_when_clean(self):
        mock_client = create_mock_ace_client({
            **MOCK_EVALUATION,
            "scan": MOCK_CLEAN_SCAN_RESPONSE,
        })
        app.dependency_overrides[get_ace_client] = lambda: mock_client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/rhg/submit", json={
                    "pipeline_id": "pipe-456",
                    "repo": "org/repo",
                    "environment": "staging",
                    "artifacts": [{"type": "kubernetes", "name": "safe.yaml", "content": SAFE_YAML}],
                })
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "ALLOW"
        assert data["pipeline_id"] == "pipe-456"

    async def test_submit_returns_block_on_high(self):
        mock_client = create_mock_ace_client(MOCK_EVALUATION)
        app.dependency_overrides[get_ace_client] = lambda: mock_client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/rhg/submit", json={
                    "pipeline_id": "pipe-123",
                    "repo": "org/repo",
                    "environment": "production",
                    "artifacts": [{"type": "kubernetes", "name": "deploy.yaml", "content": VULN_YAML}],
                })
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "BLOCK"
        assert len(data["blocking_findings"]) > 0

    async def test_non_patchable_findings_are_not_double_counted(self):
        response = {
            **MOCK_SCAN_RESPONSE,
            "findings": [
                {"rule_id": "CIS-K8S-5.2.1", "severity": "HIGH",
                 "message": "Privileged container", "artifact": "deploy.yaml",
                 "patchable": False},
                {"rule_id": "CIS-K8S-5.2.2", "severity": "HIGH",
                 "message": "Runs as root", "artifact": "deploy.yaml",
                 "patchable": False},
            ],
        }
        mock_client = create_mock_ace_client({**MOCK_EVALUATION, "scan": response})
        app.dependency_overrides[get_ace_client] = lambda: mock_client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/rhg/submit", json={
                    "pipeline_id": "pipe-dup",
                    "repo": "org/repo",
                    "environment": "production",
                    "artifacts": [{"type": "kubernetes", "name": "deploy.yaml", "content": VULN_YAML}],
                })
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "BLOCK"
        assert [f["rule_id"] for f in data["blocking_findings"]] == [
            "CIS-K8S-5.2.1",
            "CIS-K8S-5.2.2",
        ]

    async def test_health_endpoint(self):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get("/rhg/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "ok"
            assert resp.json()["service"] == "rhg"

    async def test_submit_returns_502_when_ace_fails(self):
        mock_client = create_mock_ace_client({}, status=503)
        app.dependency_overrides[get_ace_client] = lambda: mock_client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/rhg/submit", json={
                    "pipeline_id": "pipe-fail",
                    "repo": "org/repo",
                    "environment": "dev",
                    "artifacts": [],
                })
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 502


@pytest.mark.asyncio
class TestRHGSubmitWithMutation:
    async def test_submit_applies_mutations_and_patches(self):
        scan_with_findings = {
            "scan_id": "scan-mut",
            "pipeline_id": "pipe-mut",
            "risk_score": 7.5,
            "overall_severity": "HIGH",
            "findings": [
                {"rule_id": "CIS-K8S-5.2.1", "severity": "HIGH",
                 "message": "Privileged container", "artifact": "deploy.yaml", "patchable": True}
            ],
        }
        clean_scan = {
            "scan_id": "scan-rescan",
            "pipeline_id": "pipe-mut",
            "risk_score": 0.0,
            "overall_severity": "INFO",
            "findings": [],
        }
        response = {
            **MOCK_EVALUATION,
            "scan": scan_with_findings,
            "post_scan": clean_scan,
            "plans": [{
                "name": "deploy.yaml",
                "artifact_type": "kubernetes",
                "patchable_findings": scan_with_findings["findings"],
                "patches": [
                    {"op": "replace",
                     "path": "/spec/containers/0/securityContext/privileged",
                     "value": False},
                ],
                "patches_applied": ["replace /spec/containers/0/securityContext/privileged -> False"],
                "content": PATCHED_CONTENT,
                "applied": True,
                "compatibility": {
                    "compatible": True, "verdict": "COMPATIBLE",
                    "mismatches": [], "agent_reviewed": False,
                },
                "escalated_findings": [],
            }],
            "patches": [{"op": "replace",
                         "path": "/spec/containers/0/securityContext/privileged",
                         "value": False}],
            "compatibility_verdict": "COMPATIBLE",
            "ops_notified": True,
        }
        mock_client = create_mock_ace_client(response)
        app.dependency_overrides[get_ace_client] = lambda: mock_client

        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                resp = await client.post("/rhg/submit", json={
                    "pipeline_id": "pipe-mut",
                    "repo": "org/repo",
                    "environment": "staging",
                    "artifacts": [{"type": "kubernetes", "name": "deploy.yaml", "content": VULN_YAML}],
                })
        finally:
            app.dependency_overrides.clear()

        assert resp.status_code == 200
        data = resp.json()
        assert data["decision"] == "PATCHED"
        assert data["pipeline_id"] == "pipe-mut"
        assert data["scan_id"] == "scan-rescan"
        assert data["mutations_applied"] == 1
        assert data["patched_artifacts"][0]["name"] == "deploy.yaml"
