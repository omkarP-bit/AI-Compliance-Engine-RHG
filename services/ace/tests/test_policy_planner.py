"""Tests for policy-first remediation planning.

The planner is the seam that keeps OPA authoritative: policy patches are used
verbatim, non-patchable findings are never mutated, and the LLM is only a
grounded fallback for findings the policy does not classify.
"""

from __future__ import annotations

import base64
import json
from unittest.mock import AsyncMock

import pytest

from ace.agents.policy_planner import PolicyRemediationPlanner
from ace.agents.remediation_agent import RemediationAgent
from ace.agents.state import RemediationAction
from ace.llm.base import LLMResponse

K8S_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: api:1.0
          securityContext:
            privileged: true
"""

DOCKERFILE = "FROM alpine:latest\nUSER root\n"

PRIVILEGED_PATCH = {
    "op": "replace",
    "path": "/spec/containers/0/securityContext/privileged",
    "value": False,
}

FINDING = {
    "rule_id": "CIS-K8S-5.2.1",
    "severity": "HIGH",
    "message": "Privileged container",
    "artifact": "deploy.yaml",
    "patchable": True,
}


def _artifact(name="deploy.yaml", body=K8S_YAML, artifact_type="kubernetes"):
    return {
        "type": artifact_type,
        "name": name,
        "content": base64.b64encode(body.encode()).decode(),
    }


def _opa(patches=None, findings=None, healthy=True):
    def _build():
        client = AsyncMock()
        client.health = AsyncMock(return_value=healthy)
        client.evaluate_patch = AsyncMock(return_value=list(patches or []))
        client.evaluate_deny = AsyncMock(return_value=list(findings or []))
        return client

    return _build()


def _llm_agent(content):
    agent = RemediationAgent()
    agent.llm = AsyncMock()
    agent.llm.complete = AsyncMock(
        return_value=LLMResponse(content=content, model="test", provider="test")
    )
    return agent


async def _plan(planner, finding=None, artifact=None, **kwargs):
    return await planner.plan(
        finding=finding or FINDING,
        context={},
        backend_scan={"language": "python"},
        retry_count=kwargs.pop("retry_count", 0),
        artifact=artifact,
    )


@pytest.mark.asyncio
class TestPolicyPlanner:
    async def test_patchable_finding_uses_opa_patches_without_asking_the_llm(self):
        llm = _llm_agent('{"action": "ESCALATE"}')
        planner = PolicyRemediationPlanner(opa_client=_opa(patches=[PRIVILEGED_PATCH]), llm_agent=llm)

        out = await _plan(planner, artifact=_artifact())

        assert out["action"] == RemediationAction.PATCH
        assert out["proposed_patches"] == [PRIVILEGED_PATCH]
        assert out["source"] == "opa"
        assert llm.llm.complete.await_count == 0

    async def test_non_patchable_finding_is_never_mutated_or_model_planned(self):
        finding = {**FINDING, "patchable": False}
        llm = _llm_agent('{"action": "PATCH", "proposed_patches": [{"op": "add", "path": "/x", "value": 1}]}')
        planner = PolicyRemediationPlanner(opa_client=_opa(patches=[PRIVILEGED_PATCH]), llm_agent=llm)

        out = await _plan(planner, finding=finding, artifact=_artifact())

        assert out["action"] == RemediationAction.SKIP
        assert out["proposed_patches"] == []
        assert llm.llm.complete.await_count == 0

    async def test_unknown_patchable_falls_back_to_a_grounded_llm_plan(self):
        finding = {k: v for k, v in FINDING.items() if k != "patchable"}
        llm = _llm_agent(
            '{"action": "PATCH", "reason": "safe", "confidence": 0.95,'
            ' "requires_human_review": false,'
            ' "proposed_patches": [{"op": "replace",'
            ' "path": "/spec/containers/0/securityContext/privileged", "value": false}]}'
        )
        planner = PolicyRemediationPlanner(opa_client=_opa(), llm_agent=llm)

        out = await _plan(planner, finding=finding, artifact=_artifact())

        assert out["action"] == RemediationAction.PATCH
        prompt = llm.llm.complete.call_args[0][0][1].content
        assert "securityContext" in prompt
        assert "privileged" in prompt

    async def test_empty_policy_patches_fall_back_when_the_finding_still_exists(self):
        llm = _llm_agent('{"action": "ESCALATE"}')
        planner = PolicyRemediationPlanner(
            opa_client=_opa(patches=[], findings=[FINDING]), llm_agent=llm
        )

        out = await _plan(planner, artifact=_artifact())

        assert out["action"] == RemediationAction.ESCALATE
        assert llm.llm.complete.await_count == 1

    async def test_empty_policy_patches_skip_when_the_finding_was_already_cleared(self):
        llm = _llm_agent('{"action": "PATCH", "proposed_patches": [{"op": "add", "path": "/x", "value": 1}]}')
        planner = PolicyRemediationPlanner(
            opa_client=_opa(patches=[], findings=[]), llm_agent=llm
        )

        out = await _plan(planner, artifact=_artifact())

        assert out["action"] == RemediationAction.SKIP
        assert out["already_cleared"] is True
        assert llm.llm.complete.await_count == 0

    async def test_unhealthy_opa_does_not_claim_the_finding_was_cleared(self):
        llm = _llm_agent('{"action": "ESCALATE"}')
        planner = PolicyRemediationPlanner(
            opa_client=_opa(patches=[], findings=[], healthy=False), llm_agent=llm
        )

        out = await _plan(planner, artifact=_artifact())

        assert out["action"] == RemediationAction.ESCALATE
        assert llm.llm.complete.await_count == 1

    async def test_missing_artifact_escalates_without_an_ungrounded_plan(self):
        llm = _llm_agent('{"action": "PATCH", "proposed_patches": [{"op": "add", "path": "/x", "value": 1}]}')
        planner = PolicyRemediationPlanner(opa_client=_opa(), llm_agent=llm)

        out = await _plan(planner, artifact=None)

        assert out["action"] == RemediationAction.ESCALATE
        assert "not submitted" in out["reason"]
        assert llm.llm.complete.await_count == 0

    async def test_undecodable_artifact_escalates(self):
        llm = _llm_agent('{"action": "ESCALATE"}')
        planner = PolicyRemediationPlanner(opa_client=_opa(), llm_agent=llm)
        broken = {"type": "kubernetes", "name": "deploy.yaml", "content": "!!! not base64 !!!"}

        out = await _plan(planner, artifact=broken)

        assert out["action"] == RemediationAction.ESCALATE
        assert "decode" in out["reason"]
        assert llm.llm.complete.await_count == 0

    async def test_dockerfile_policy_patch_is_applied_without_an_llm(self):
        dockerfile_finding = {
            "rule_id": "DOCKER-001",
            "severity": "MEDIUM",
            "message": "Runs as root",
            "artifact": "Dockerfile",
            "patchable": True,
        }
        patch = {"op": "replace", "path": "/instructions/1/args", "value": "appuser"}
        llm = _llm_agent('{"action": "ESCALATE"}')
        planner = PolicyRemediationPlanner(opa_client=_opa(patches=[patch]), llm_agent=llm)

        out = await _plan(
            planner,
            finding=dockerfile_finding,
            artifact=_artifact("Dockerfile", DOCKERFILE, "dockerfile"),
        )

        assert out["action"] == RemediationAction.PATCH
        assert out["proposed_patches"] == [patch]
        assert llm.llm.complete.await_count == 0


@pytest.mark.asyncio
class TestGroundedPlannerRejectsGuessedPointers:
    async def test_dockerfile_from_pointer_is_rejected(self):
        finding = {
            "rule_id": "CIS-DL-1.1",
            "severity": "MEDIUM",
            "message": "Floating tag",
            "artifact": "Dockerfile",
        }
        llm = _llm_agent(
            json.dumps(
                {
                    "action": "PATCH",
                    "reason": "pin",
                    "confidence": 0.99,
                    "requires_human_review": False,
                    "proposed_patches": [
                        {"op": "replace", "path": "/FROM", "value": "alpine:3.20"}
                    ],
                }
            )
        )
        planner = PolicyRemediationPlanner(opa_client=_opa(), llm_agent=llm)

        out = await _plan(
            planner,
            finding=finding,
            artifact=_artifact("Dockerfile", DOCKERFILE, "dockerfile"),
        )

        assert out["action"] == RemediationAction.ESCALATE
        assert out["proposed_patches"] == []
