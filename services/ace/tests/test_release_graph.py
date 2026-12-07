"""Integration tests for the LangGraph release-hardening loop.

The agents are stubbed (they have their own unit tests) but the graph, its
routing, the real ``PatchEngine``, the real artifact codec and the real
compatibility checker all run for real. OPA is stubbed at the transport
boundary only.
"""

import asyncio
import base64
import json
from unittest.mock import AsyncMock

import pytest
import yaml

from ace.agents.graph import (
    build_release_graph,
    merge_lane_results,
    partition_finding_lanes,
    recursion_config,
    run_release_loop,
)
from ace.agents.policy_planner import PolicyRemediationPlanner
from ace.agents.state import GateDecision, NextAction, Verdict, initial_state
from ace.engine.artifact_codec import decode_content
from ace.parsers.dockerfile import DockerfileParser

BACKEND_SCAN = {
    "language": "python",
    "port_bindings": [8000],
    "env_vars_used": ["DATABASE_URL"],
    "routes": ["/health"],
    "frameworks": ["fastapi"],
}

DEPLOY_YAML = """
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
          env:
            - name: DATABASE_URL
              value: postgres://x
"""

FINDING_PRIVILEGED = {
    "rule_id": "CIS-K8S-5.2.1",
    "severity": "HIGH",
    "message": "Privileged container",
    "artifact": "deploy.yaml",
    "patchable": True,
}

FINDING_RUNAS = {
    "rule_id": "CIS-K8S-5.2.8",
    "severity": "MEDIUM",
    "message": "Container runs as root",
    "artifact": "deploy.yaml",
    "patchable": True,
}

# ``/ace/scan`` normalises a Deployment to expose containers at ``spec.containers``
# *as well as* the nested ``spec.template.spec.containers``, and OPA is evaluated
# against that normalised document. Findings therefore point at the flattened path,
# and that is the only path a patch must touch to affect the re-scan.
PRIVILEGED_PATCH = [
    {"op": "replace", "path": "/spec/containers/0/securityContext/privileged", "value": False}
]
RUNAS_PATCH = [
    {"op": "replace", "path": "/spec/containers/0/securityContext/runAsNonRoot", "value": True}
]

COMPOSE_YAML = """
version: "3.8"
services:
  web:
    image: nginx:1.25
    ports:
      - "8080:80"
    environment:
      DB_PASSWORD: admin123
"""

FINDING_COMPOSE = {
    "rule_id": "DC-7",
    "severity": "MEDIUM",
    "message": "Service exposes port on all interfaces",
    "artifact": "docker-compose.yml",
    "patchable": True,
}

COMPOSE_PATCH = [
    {"op": "replace", "path": "/services/0/ports/0", "value": "127.0.0.1:8080:80"}
]

PASS = {"verdict": Verdict.PASS, "next_action": NextAction.GATE, "diagnosis": "fixed", "retry_safe": False}


def _b64(content: str) -> str:
    """Artifacts carry base64 bodies, same contract as ``/ace/scan``."""
    return base64.b64encode(content.encode()).decode()


def _artifacts(content=DEPLOY_YAML):
    return [{"type": "kubernetes", "name": "deploy.yaml", "content": _b64(content)}]


def _deploy_artifact(name: str, privileged: bool = True) -> dict:
    content = f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name.split('.')[0]}
spec:
  template:
    spec:
      containers:
        - name: api
          image: api:1.0
          securityContext:
            privileged: {str(privileged).lower()}
"""
    return {"type": "kubernetes", "name": name, "content": _b64(content)}


def _finding(rule_id: str, artifact: str, severity: str = "HIGH") -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "message": f"finding {rule_id}",
        "artifact": artifact,
        "patchable": True,
    }


def _patched(out, index=0):
    return decode_content(out["patched_artifacts"][index]["content"])


def _plan(patches, action="PATCH", confidence=0.95, review=False, reason="safe", already_cleared=False):
    return {
        "action": action,
        "reason": reason,
        "confidence": confidence,
        "requires_human_review": review,
        "proposed_patches": patches,
        "safety_notes": "",
        "already_cleared": already_cleared,
    }


class StubContext:
    name = "stub-context"

    async def analyze(self, state, finding):
        return {
            "what_is_deployed": "prod API",
            "why_violation_matters": finding.get("message", ""),
            "affected_components": ["api"],
            "context_risk_note": "",
        }


class TrackingContext:
    """Records overlap and order so concurrency can be asserted directly."""

    name = "tracking-context"

    def __init__(self, delay: float = 0.05):
        self.delay = delay
        self.active = 0
        self.peak = 0
        self.order: list[str] = []

    async def analyze(self, state, finding):
        self.order.append(finding.get("rule_id"))
        self.active += 1
        self.peak = max(self.peak, self.active)
        await asyncio.sleep(self.delay)
        self.active -= 1
        return {"why_violation_matters": finding.get("message", "")}


class StubRemediation:
    """Yields canned plans in order, repeating the last one forever.

    ``by_rule`` returns a plan based on the finding instead of call order, which
    is required when independent findings run concurrently.
    """

    name = "stub-remediation"

    def __init__(self, plans, by_rule=None):
        self.plans = list(plans)
        self.by_rule = dict(by_rule or {})
        self.calls = []

    async def plan(self, finding, context, backend_scan, retry_count=0, artifact=None):
        self.calls.append({"rule_id": finding.get("rule_id"), "retry_count": retry_count})
        if self.by_rule:
            return dict(self.by_rule[finding.get("rule_id")])
        return dict(self.plans[min(len(self.calls) - 1, len(self.plans) - 1)])


class StubVerification:
    name = "stub-verification"

    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    async def evaluate(
        self, finding, remediation_plan, rescan_findings, compatibility_result, retry_count, max_retries
    ):
        self.calls.append(
            {
                "rule_id": finding.get("rule_id"),
                "rescan_findings": rescan_findings,
                "compatibility_result": compatibility_result,
                "retry_count": retry_count,
            }
        )
        return dict(self.results[min(len(self.calls) - 1, len(self.results) - 1)])


def _opa(health=True, findings=None, error=None):
    client = AsyncMock()
    client.health = AsyncMock(return_value=health)
    if error is not None:
        client.evaluate_deny = AsyncMock(side_effect=error)
    else:
        client.evaluate_deny = AsyncMock(return_value=list(findings or []))
    return client


def _graph(rem, verif, opa=None, **build_kw):
    return build_release_graph(
        agents={"reasoning": StubContext(), "plan_remediation": rem, "verification": verif},
        opa_client=opa if opa is not None else _opa(),
        **build_kw,
    )


def _state(findings, **kw):
    kw.setdefault("artifacts", _artifacts())
    kw.setdefault("backend_scan", BACKEND_SCAN)
    return initial_state("p-1", findings=findings, **kw)


@pytest.mark.asyncio
class TestReleaseGraphRouting:
    async def test_no_findings_allows_immediately(self):
        rem, verif = StubRemediation([]), StubVerification([])
        out = await run_release_loop(_graph(rem, verif), initial_state("p1", artifacts=_artifacts()))
        assert out["decision"] == GateDecision.ALLOW
        assert out["patches_applied"] == []
        assert rem.calls == [] and verif.calls == []

    async def test_single_finding_is_remediated_and_passes(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.PATCHED
        assert out["verification_result"] == Verdict.PASS
        assert out["escalated"] is False
        assert len(out["patched_artifacts"]) == 1
        assert yaml.safe_load(_patched(out))["spec"]["containers"][0]["securityContext"]["privileged"] is False

    async def test_patch_is_applied_by_the_real_patch_engine(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        applied = [a for a in out["audit_trail"] if a.get("step") == "mutation_applied"]
        assert applied
        assert applied[0]["applied_ops"] == ["replace /spec/containers/0/securityContext/privileged -> False"]

    async def test_both_findings_are_processed_not_just_the_first(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH), _plan(RUNAS_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED, FINDING_RUNAS])
        )
        assert [c["rule_id"] for c in rem.calls] == ["CIS-K8S-5.2.1", "CIS-K8S-5.2.8"]
        assert out["decision"] == GateDecision.PATCHED
        assert len(out["resolved_findings"]) == 2

    async def test_second_patch_builds_on_the_first(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH), _plan(RUNAS_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED, FINDING_RUNAS])
        )
        security = yaml.safe_load(_patched(out))["spec"]["containers"][0]["securityContext"]
        assert security["privileged"] is False
        assert security["runAsNonRoot"] is True
        # One entry per artifact, not one per finding.
        assert len(out["patched_artifacts"]) == 1

    async def test_patched_docker_compose_artifact_can_be_rescanned(self):
        # Verification decodes the *patched* compose artifact. That body is the
        # normalised document (services is a list), so the parser must not try
        # to re-normalise it as a raw compose mapping.
        artifacts = [
            {
                "type": "docker_compose",
                "name": "docker-compose.yml",
                "content": _b64(COMPOSE_YAML),
            }
        ]
        rem = StubRemediation([_plan(COMPOSE_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state([FINDING_COMPOSE], artifacts=artifacts),
        )

        assert out["decision"] == GateDecision.PATCHED
        assert out["verification_result"] == Verdict.PASS
        patched = decode_content(out["patched_artifacts"][0]["content"])
        assert "127.0.0.1:8080:80" in patched

    async def test_per_finding_state_is_reset_between_findings(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH), _plan(RUNAS_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED, FINDING_RUNAS])
        )
        assert [a.get("step") for a in out["audit_trail"]].count("next_finding") == 1
        assert out["retry_count"] == 0

    async def test_untouched_artifact_content_is_preserved(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        document = yaml.safe_load(_patched(out))
        assert document["apiVersion"] == "apps/v1"
        assert document["metadata"]["name"] == "api"
        assert document["spec"]["template"]["spec"]["containers"][0]["image"] == "api:1.0"


@pytest.mark.asyncio
class TestReleaseGraphEscalation:
    async def test_low_confidence_blocks_the_release(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH, confidence=0.4)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert out["escalated"] is True
        assert "0.40" in out["escalation_reason"]
        assert out["patches_applied"] == []

    async def test_human_review_flag_blocks_the_release(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH, review=True)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert out["patched_artifacts"] == []

    async def test_explicit_escalate_action_blocks(self):
        rem = StubRemediation([_plan([], action="ESCALATE", reason="no safe automated fix")])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert "no safe automated fix" in out["escalation_reason"]

    async def test_blocking_severity_that_is_skipped_blocks(self):
        rem = StubRemediation([_plan([], action="SKIP", reason="needs redesign")])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK

    async def test_already_cleared_high_finding_resolves_instead_of_blocking(self):
        # A prior patch (or an already-fixed submission) removed the finding
        # from the artifact. That must count as resolved, even at HIGH.
        rem = StubRemediation(
            [_plan([], action="SKIP", reason="already fixed", already_cleared=True)]
        )
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED])
        )
        assert out["decision"] == GateDecision.ALLOW
        assert out["blocked_findings"] == []
        assert out["resolved_findings"][0]["already_cleared"] is True
        assert out["patched_artifacts"] == []

    async def test_non_blocking_skip_is_recorded_as_resolved(self):
        rem = StubRemediation([_plan([], action="SKIP", reason="accepted risk")])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_RUNAS]))
        assert out["decision"] == GateDecision.ALLOW
        assert out["resolved_findings"][0]["skipped"] is True
        # A SKIP must never be routed through the mutator, or it would report a
        # patch that changed nothing.
        assert out["patched_artifacts"] == []
        assert [a.get("step") for a in out["audit_trail"]].count("mutation_applied") == 0

    async def test_missing_artifact_escalates(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        finding = {**FINDING_PRIVILEGED, "artifact": "nope.yaml"}
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([finding]))
        assert out["decision"] == GateDecision.BLOCK
        assert "not submitted" in out["escalation_reason"]

    async def test_finding_without_artifact_reference_escalates(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        finding = {k: v for k, v in FINDING_PRIVILEGED.items() if k != "artifact"}
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([finding]))
        assert out["decision"] == GateDecision.BLOCK
        assert "no artifact reference" in out["escalation_reason"]

    async def test_undecodable_artifact_escalates(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        artifacts = [{"type": "kubernetes", "name": "deploy.yaml", "content": "!!! not base64 !!!"}]
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED], artifacts=artifacts)
        )
        assert out["decision"] == GateDecision.BLOCK
        assert "decode" in out["escalation_reason"]

    async def test_medium_escalation_continues_to_the_remaining_findings(self):
        # A MEDIUM finding the planner could not handle must not stop the loop
        # before the HIGH finding behind it is processed.
        rem = StubRemediation(
            [
                _plan([], action="ESCALATE", reason="needs review"),
                _plan(PRIVILEGED_PATCH),
            ]
        )
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state([FINDING_RUNAS, FINDING_PRIVILEGED]),
        )

        assert [c["rule_id"] for c in rem.calls] == ["CIS-K8S-5.2.8", "CIS-K8S-5.2.1"]
        assert out["decision"] == GateDecision.PATCHED
        assert out["blocked_findings"] == []
        assert out["escalated"] is True
        assert out["hard_failure"] is False

    async def test_medium_missing_artifact_continues_to_the_remaining_findings(self):
        missing = {**FINDING_RUNAS, "artifact": "nope.yaml"}
        rem = StubRemediation(
            [],
            by_rule={
                "CIS-K8S-5.2.8": _plan(RUNAS_PATCH),
                "CIS-K8S-5.2.1": _plan(PRIVILEGED_PATCH),
            },
        )
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state([missing, FINDING_PRIVILEGED]),
        )

        # Independent artifacts may run concurrently, so only membership is
        # guaranteed; both findings must still be planned.
        assert sorted(c["rule_id"] for c in rem.calls) == ["CIS-K8S-5.2.1", "CIS-K8S-5.2.8"]
        assert out["decision"] == GateDecision.PATCHED
        assert out["blocked_findings"] == []

    async def test_incompatible_is_a_hard_stop_before_remaining_findings(self):
        # 9999 is not among the backend's bindings, so compatibility fails. The
        # INCOMPATIBLE verdict is a hard stop even for a MEDIUM finding.
        bad_patch = [
            {"op": "replace", "path": "/spec/containers/0/containerPort", "value": 9999}
        ]
        rem = StubRemediation([_plan(bad_patch), _plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state([FINDING_RUNAS, FINDING_PRIVILEGED]),
        )

        assert len(rem.calls) == 1
        assert out["compatibility_result"] == "INCOMPATIBLE"
        assert out["decision"] == GateDecision.BLOCK
        assert out["hard_failure"] is True
        assert out["escalated"] is True


@pytest.mark.asyncio
class TestReleaseGraphRetries:
    async def test_retry_reapplies_with_incremented_count(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        verif = StubVerification(
            [
                {"verdict": Verdict.FAIL, "next_action": NextAction.RETRY, "diagnosis": "no-op", "retry_safe": True},
                PASS,
            ]
        )
        out = await run_release_loop(
            _graph(rem, verif), _state([FINDING_PRIVILEGED], max_retries=3)
        )
        assert [c["retry_count"] for c in rem.calls] == [0, 1]
        assert out["decision"] == GateDecision.PATCHED
        assert out["retry_count"] == 1

    async def test_retry_stops_at_max_retries(self):
        retry = {
            "verdict": Verdict.FAIL,
            "next_action": NextAction.RETRY,
            "diagnosis": "still broken",
            "retry_safe": True,
        }
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([retry])), _state([FINDING_PRIVILEGED], max_retries=2)
        )
        # max_retries counts retries *after* the first attempt: 2 retries, 3 plans.
        assert [c["retry_count"] for c in rem.calls] == [0, 1, 2]
        assert out["decision"] == GateDecision.BLOCK
        assert "retry" in out["escalation_reason"].lower()

    async def test_unsafe_retry_is_refused_even_while_retries_remain(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        verif = StubVerification(
            [
                {
                    "verdict": Verdict.FAIL,
                    "next_action": NextAction.RETRY,
                    "diagnosis": "risky",
                    "retry_safe": False,
                }
            ]
        )
        out = await run_release_loop(
            _graph(rem, verif), _state([FINDING_PRIVILEGED], max_retries=5)
        )
        assert len(rem.calls) == 1
        assert out["decision"] == GateDecision.BLOCK

    async def test_escalation_from_verification_blocks(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        verif = StubVerification(
            [
                {
                    "verdict": Verdict.FAIL,
                    "next_action": NextAction.ESCALATE,
                    "diagnosis": "cannot fix automatically",
                    "escalation_reason": "needs a human",
                }
            ]
        )
        out = await run_release_loop(_graph(rem, verif), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert out["escalation_reason"] == "needs a human"

    async def test_fail_without_escalation_is_left_to_the_gate(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        verif = StubVerification(
            [
                {
                    "verdict": Verdict.FAIL,
                    "next_action": NextAction.GATE,
                    "diagnosis": "unclear",
                    "retry_safe": False,
                }
            ]
        )
        out = await run_release_loop(_graph(rem, verif), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert out["escalated"] is False
        assert out["blocked_findings"][0]["compatibility_result"] == "COMPATIBLE"


@pytest.mark.asyncio
class TestReleaseGraphCompatibilityAndRescan:
    async def test_incompatible_backend_blocks_even_if_verifier_says_pass(self):
        # Port 9999 is not among the backend's bindings, so the compatibility
        # check escalates. The stub verifier then claims everything is fine —
        # the graph must not take its word for it.
        rem = StubRemediation([_plan([{"op": "replace", "path": "/spec/containers/0/containerPort", "value": 9999}])])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["compatibility_result"] == "INCOMPATIBLE"
        assert out["verification_result"] == Verdict.INCOMPATIBLE
        assert out["decision"] == GateDecision.BLOCK
        assert out["escalated"] is True
        assert "INCOMPATIBLE" in out["escalation_reason"]

    async def test_incompatible_backend_also_blocks_when_the_verifier_asks_to_retry(self):
        rem = StubRemediation([_plan([{"op": "replace", "path": "/spec/containers/0/containerPort", "value": 9999}])])
        verif = StubVerification(
            [{"verdict": Verdict.FAIL, "next_action": NextAction.RETRY, "diagnosis": "retry", "retry_safe": True}]
        )
        out = await run_release_loop(_graph(rem, verif), _state([FINDING_PRIVILEGED], max_retries=3))
        assert len(rem.calls) == 1
        assert out["decision"] == GateDecision.BLOCK

    async def test_malformed_pointer_escalates_instead_of_crashing_the_run(self):
        # PatchEngine converts KeyError/IndexError/TypeError into a
        # create-on-missing fallback but lets ValueError escape. A model can
        # easily propose a name where a list index is required.
        rem = StubRemediation([_plan([{"op": "remove", "path": "/spec/containers/0/env/DATABASE_URL"}])])
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert "could not be applied" in out["escalation_reason"]
        assert out["patched_artifacts"] == []

    async def test_unknown_probe_path_downgrades_to_needs_review(self):
        rem = StubRemediation(
            [
                _plan(
                    [
                        {
                            "op": "replace",
                            "path": "/spec/containers/0/readinessProbe/httpGet/path",
                            "value": "/readyz",
                        }
                    ]
                )
            ]
        )
        out = await run_release_loop(_graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED]))
        assert out["compatibility_result"] == "NEEDS_REVIEW"
        assert out["decision"] == GateDecision.PATCHED

    async def test_compatibility_is_skipped_without_a_backend_profile(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_PRIVILEGED], backend_scan={})
        )
        assert out["compatibility_result"] == "SKIPPED"
        assert out["decision"] == GateDecision.PATCHED

    async def test_rescan_receives_the_patched_normalised_document(self):
        opa = _opa()
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        await run_release_loop(_graph(rem, StubVerification([PASS]), opa=opa), _state([FINDING_PRIVILEGED]))
        policy, document = opa.evaluate_deny.call_args[0]
        assert policy == "ace/cis/kubernetes"
        assert document["spec"]["containers"][0]["securityContext"]["privileged"] is False

    async def test_opa_outage_during_rescan_blocks_rather_than_pretending_to_pass(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS]), opa=_opa(health=False)), _state([FINDING_PRIVILEGED])
        )
        assert out["decision"] == GateDecision.BLOCK
        assert "OPA" in out["escalation_reason"]
        assert out["verification_result"] != Verdict.PASS

    async def test_opa_error_during_rescan_blocks(self):
        opa = _opa(error=RuntimeError("connection reset"))
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        out = await run_release_loop(_graph(rem, StubVerification([PASS]), opa=opa), _state([FINDING_PRIVILEGED]))
        assert out["decision"] == GateDecision.BLOCK
        assert "connection reset" in out["escalation_reason"]

    async def test_remaining_rescan_findings_are_surfaced_to_the_verifier(self):
        remaining = {**FINDING_PRIVILEGED, "still": True}
        opa = _opa(findings=[remaining])
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        verif = StubVerification([PASS])
        out = await run_release_loop(_graph(rem, verif, opa=opa), _state([FINDING_PRIVILEGED]))
        assert verif.calls[0]["rescan_findings"] == [remaining]
        assert out["last_rescan_findings"] == [remaining]

    async def test_privileged_false_is_visible_at_both_container_paths(self):
        """The K8s parser aliases the flattened and nested container lists.

        ``spec.containers`` and ``spec.template.spec.containers`` hold the *same*
        objects, so a patch applied through either pointer is visible through
        both and the re-scan agrees either way. Worth pinning: if that aliasing
        is ever removed, a patch aimed at the wrong path would silently stop
        clearing the finding, and this test would catch the regression.
        """
        opa = _opa()
        nested = [
            {
                "op": "replace",
                "path": "/spec/template/spec/containers/0/securityContext/privileged",
                "value": False,
            }
        ]
        rem = StubRemediation([_plan(nested)])
        await run_release_loop(_graph(rem, StubVerification([PASS]), opa=opa), _state([FINDING_PRIVILEGED]))
        rescan_doc = opa.evaluate_deny.call_args[0][1]
        assert rescan_doc["spec"]["containers"][0]["securityContext"]["privileged"] is False
        assert rescan_doc["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"] is False

    async def test_mutation_does_not_mutate_the_caller_s_artifact(self):
        opa = _opa()
        rem = StubRemediation([_plan(PRIVILEGED_PATCH)])
        state = _state([FINDING_PRIVILEGED])
        await run_release_loop(_graph(rem, StubVerification([PASS]), opa=opa), state)
        # PatchEngine deep-copies, so the submitted artifact must be pristine.
        rescan_doc = opa.evaluate_deny.call_args[0][1]
        assert rescan_doc["spec"]["containers"][0]["securityContext"]["privileged"] is False
        assert state["patched_artifacts"] == []


class TestNonKubernetesArtifacts:
    @pytest.mark.asyncio
    async def test_dockerfile_is_patched_in_its_normalised_form(self):
        dockerfile = "FROM python:3.11\nUSER root\nEXPOSE 8000\n"
        finding = {
            "rule_id": "DOCKER-001",
            "severity": "MEDIUM",
            "message": "Runs as root",
            "artifact": "Dockerfile",
        }
        rem = StubRemediation([_plan([{"op": "replace", "path": "/instructions/1/args", "value": "appuser"}])])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state(
                [finding],
                artifacts=[{"type": "dockerfile", "name": "Dockerfile", "content": _b64(dockerfile)}],
            ),
        )
        # The mutation patches the normalised instruction; the patched artifact
        # must re-encode as Dockerfile text (not JSON) so a re-scan re-parses it
        # through the same normaliser. ``metadata`` is re-derived from the text.
        assert _patched(out).startswith("FROM python:3.11\n")
        patched = DockerfileParser().parse(_patched(out), "Dockerfile").raw
        assert patched["instructions"] == [
            {"instruction": "FROM", "args": "python:3.11"},
            {"instruction": "USER", "args": "appuser"},
            {"instruction": "EXPOSE", "args": "8000"},
        ]
        assert patched["metadata"]["user"] == "appuser"
        assert patched["metadata"]["exposed_ports"] == ["8000"]

    @pytest.mark.asyncio
    async def test_github_workflow_is_patched_as_yaml(self):
        workflow = {
            "name": "ci",
            "jobs": {"build": {"runs-on": "ubuntu-latest", "permissions": {"contents": "write"}}},
        }
        finding = {
            "rule_id": "GHA-001",
            "severity": "HIGH",
            "message": "Over-permissive workflow token",
            "artifact": ".github/workflows/ci.yml",
        }
        rem = StubRemediation(
            [_plan([{"op": "replace", "path": "/jobs/build/permissions/contents", "value": "read"}])]
        )
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state(
                [finding],
                artifacts=[
                    {
                        "type": "github_actions",
                        "name": ".github/workflows/ci.yml",
                        "content": _b64(yaml.safe_dump(workflow)),
                    }
                ],
            ),
        )
        patched = yaml.safe_load(_patched(out))
        assert patched["jobs"]["build"]["permissions"]["contents"] == "read"
        assert patched["name"] == "ci"
        assert patched["jobs"]["build"]["runs-on"] == "ubuntu-latest"

    @pytest.mark.asyncio
    async def test_terraform_plan_json_is_patched_as_json(self):
        plan = {"resource_changes": [{"address": "aws_s3_bucket.b", "change": {"actions": ["create"]}}]}
        finding = {"rule_id": "CIS-TERRAFORM-1", "severity": "MEDIUM", "message": "No encryption", "artifact": "plan.json"}
        rem = StubRemediation(
            [_plan([{"op": "replace", "path": "/resource_changes/0/change/actions", "value": ["delete"]}])]
        )
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])),
            _state(
                [finding],
                artifacts=[{"type": "terraform", "name": "plan.json", "content": _b64(json.dumps(plan))}],
            ),
        )
        patched = json.loads(_patched(out))
        assert patched["resource_changes"][0]["change"]["actions"] == ["delete"]
        assert patched["resource_changes"][0]["address"] == "aws_s3_bucket.b"


@pytest.mark.asyncio
class TestPolicyPlannerWiring:
    """The real planner must drive the graph, not just its unit tests.

    These pin the seam the agentic loop actually runs: the default planner is
    constructed with the graph's OPA client, so a policy-authored patch flows
    through ``PatchEngine`` without the model being consulted.
    """

    async def test_policy_patch_is_applied_without_consulting_the_model(self):
        opa = _opa(findings=[])
        opa.evaluate_patch = AsyncMock(return_value=list(PRIVILEGED_PATCH))

        class _NeverLLM:
            name = "never"

            async def plan(self, **kwargs):
                raise AssertionError("policy patchable findings must not ask the model")

        planner = PolicyRemediationPlanner(opa_client=opa, llm_agent=_NeverLLM())
        graph = build_release_graph(
            agents={
                "reasoning": StubContext(),
                "plan_remediation": planner,
                "verification": StubVerification([PASS]),
            },
            opa_client=opa,
        )

        out = await run_release_loop(graph, _state([FINDING_PRIVILEGED]))

        assert out["decision"] == GateDecision.PATCHED
        assert out["patches_applied"] == PRIVILEGED_PATCH
        assert yaml.safe_load(_patched(out))["spec"]["containers"][0]["securityContext"][
            "privileged"
        ] is False

    async def test_non_patchable_finding_is_not_mutated_or_model_planned(self):
        opa = _opa(findings=[])
        opa.evaluate_patch = AsyncMock(return_value=list(PRIVILEGED_PATCH))

        class _NeverLLM:
            name = "never"

            async def plan(self, **kwargs):
                raise AssertionError("non-patchable findings must not ask the model")

        planner = PolicyRemediationPlanner(opa_client=opa, llm_agent=_NeverLLM())
        graph = build_release_graph(
            agents={
                "reasoning": StubContext(),
                "plan_remediation": planner,
                "verification": StubVerification([PASS]),
            },
            opa_client=opa,
        )

        finding = {**FINDING_RUNAS, "patchable": False}
        out = await run_release_loop(graph, _state([finding]))

        assert out["decision"] == GateDecision.ALLOW
        assert out["patches_applied"] == []
        assert out["audit_trail"][-1]["step"] == "gate"


@pytest.mark.asyncio
class TestParallelFindingLanes:
    async def test_independent_artifacts_run_concurrently(self):
        probe = TrackingContext()
        graph = build_release_graph(
            agents={
                "reasoning": probe,
                "plan_remediation": StubRemediation([_plan(PRIVILEGED_PATCH)]),
                "verification": StubVerification([PASS]),
            },
            opa_client=_opa(),
        )
        state = _state(
            [_finding("R-A", "a.yaml"), _finding("R-B", "b.yaml")],
            artifacts=[_deploy_artifact("a.yaml"), _deploy_artifact("b.yaml")],
        )

        out = await run_release_loop(graph, state)

        assert probe.peak == 2
        assert out["decision"] == GateDecision.PATCHED
        assert {a["name"] for a in out["patched_artifacts"]} == {"a.yaml", "b.yaml"}
        assert len(out["resolved_findings"]) == 2
        # Timings are tagged with the lane that produced them so a client can
        # still attribute latency in a multi-artifact run.
        assert {t.get("lane") for t in out["node_timings"]} == {0, 1}

    async def test_same_artifact_findings_stay_ordered(self):
        probe = TrackingContext(delay=0)
        graph = build_release_graph(
            agents={
                "reasoning": probe,
                "plan_remediation": StubRemediation(
                    [_plan(PRIVILEGED_PATCH), _plan(RUNAS_PATCH)]
                ),
                "verification": StubVerification([PASS]),
            },
            opa_client=_opa(),
        )

        out = await run_release_loop(
            graph, _state([FINDING_PRIVILEGED, FINDING_RUNAS])
        )

        assert probe.order == ["CIS-K8S-5.2.1", "CIS-K8S-5.2.8"]
        security = yaml.safe_load(_patched(out))["spec"]["containers"][0]["securityContext"]
        assert security["privileged"] is False
        assert security["runAsNonRoot"] is True
        assert len(out["patched_artifacts"]) == 1

    async def test_merged_decision_is_the_worst_lane(self):
        graph = build_release_graph(
            agents={
                "reasoning": StubContext(),
                "plan_remediation": StubRemediation(
                    [],
                    by_rule={
                        "R-BLOCK": _plan(PRIVILEGED_PATCH, confidence=0.4),
                        "R-PATCH": _plan(PRIVILEGED_PATCH),
                    },
                ),
                "verification": StubVerification([PASS]),
            },
            opa_client=_opa(),
        )
        state = _state(
            [_finding("R-BLOCK", "a.yaml"), _finding("R-PATCH", "b.yaml")],
            artifacts=[_deploy_artifact("a.yaml"), _deploy_artifact("b.yaml")],
        )

        out = await run_release_loop(graph, state)

        assert out["decision"] == GateDecision.BLOCK
        assert out["hard_failure"] is False
        assert [f["rule_id"] for f in out["blocked_findings"]] == ["R-BLOCK"]
        assert [f["rule_id"] for f in out["resolved_findings"]] == ["R-PATCH"]
        assert {a["name"] for a in out["patched_artifacts"]} == {"b.yaml"}
        assert out["escalated"] is True
        assert out["audit_trail"][-1]["step"] == "gate"
        assert out["audit_trail"][-1]["lanes"] == 2
        # The consolidated gate counts every mutation, not just the last
        # finding's patches in each lane.
        assert out["audit_trail"][-1]["mutations_applied"] == 1
        assert len(out["patches_applied"]) == 1

    async def test_parallelism_can_be_disabled(self):
        probe = TrackingContext(delay=0.02)
        graph = build_release_graph(
            agents={
                "reasoning": probe,
                "plan_remediation": StubRemediation([_plan(PRIVILEGED_PATCH)]),
                "verification": StubVerification([PASS]),
            },
            opa_client=_opa(),
        )
        state = _state(
            [_finding("R-A", "a.yaml"), _finding("R-B", "b.yaml")],
            artifacts=[_deploy_artifact("a.yaml"), _deploy_artifact("b.yaml")],
        )

        out = await run_release_loop(graph, state, parallel=False)

        assert probe.peak == 1
        assert out["decision"] == GateDecision.PATCHED
        # The serial path does not tag timings with a lane.
        assert all("lane" not in t for t in out["node_timings"])


class TestFindingLanePartition:
    def test_partition_groups_by_artifact_in_first_seen_order(self):
        findings = [
            _finding("A1", "a.yaml"),
            _finding("B1", "b.yaml"),
            _finding("A2", "a.yaml"),
            {**_finding("X1", ""), "artifact": None},
        ]
        lanes = partition_finding_lanes(findings)
        assert [[f["rule_id"] for f in lane] for lane in lanes] == [
            ["A1", "A2"],
            ["B1"],
            ["X1"],
        ]


class TestLaneMerge:
    def test_dedupes_patched_artifacts_by_name(self):
        merged = merge_lane_results(
            _state([FINDING_PRIVILEGED]),
            [
                {
                    "decision": GateDecision.PATCHED,
                    "patched_artifacts": [{"name": "a.yaml", "content": "one"}],
                    "audit_trail": [],
                },
                {
                    "decision": GateDecision.PATCHED,
                    "patched_artifacts": [{"name": "a.yaml", "content": "two"}],
                    "audit_trail": [],
                },
            ],
        )
        assert [a["content"] for a in merged["patched_artifacts"]] == ["two"]
        assert merged["decision"] == GateDecision.PATCHED


@pytest.mark.asyncio
class TestAgentTimingAndFailures:
    async def test_graph_records_per_node_timings(self):
        rem = StubRemediation([_plan(RUNAS_PATCH)])
        out = await run_release_loop(
            _graph(rem, StubVerification([PASS])), _state([FINDING_RUNAS])
        )
        nodes = [entry["node"] for entry in out["node_timings"]]
        assert "analyzing" in nodes
        assert "plan_remediation" in nodes
        assert "verification" in nodes
        assert all("duration_ms" in entry for entry in out["node_timings"])

    async def test_agent_exception_escalates_instead_of_raising(self):
        class ExplodingVerification:
            name = "boom"

            async def evaluate(self, *args, **kwargs):
                raise TimeoutError("model did not respond")

        out = await run_release_loop(
            _graph(StubRemediation([_plan(RUNAS_PATCH)]), ExplodingVerification()),
            _state([FINDING_RUNAS]),
        )
        assert out["escalated"] is True
        assert out["hard_failure"] is True
        assert any(
            t.get("node") == "verification" and t.get("error") == "TimeoutError"
            for t in out["node_timings"]
        )
        assert any(e.get("step") == "agent_escalated" for e in out["audit_trail"])

class TestRecursionConfig:
    def test_limit_scales_with_findings_and_retries(self):
        assert recursion_config({"findings": [1] * 3, "max_retries": 3})["recursion_limit"] > 25

    def test_limit_has_a_floor_for_empty_state(self):
        assert recursion_config({})["recursion_limit"] > 0

    @pytest.mark.asyncio
    async def test_sized_limit_completes_a_run_the_default_limit_would_truncate(self):
        rem = StubRemediation([_plan(PRIVILEGED_PATCH), _plan(RUNAS_PATCH)])
        state = _state([FINDING_PRIVILEGED, FINDING_RUNAS], max_retries=3)
        # LangGraph's stock limit is 25 super-steps; two findings plus retry
        # headroom exceeds it, so the graph must be driven with a sized config.
        assert recursion_config(state)["recursion_limit"] > 25
        out = await _graph(rem, StubVerification([PASS])).ainvoke(
            state, config=recursion_config(state)
        )
        assert out["decision"] == GateDecision.PATCHED
        assert len(out["resolved_findings"]) == 2
