"""Policy-first remediation planning.

OPA is the sole policy authority. When the policy marks a finding
``patchable``, its own ``patch`` rules are the remediation: the LLM is not
asked to invent one. Findings the policy marks non-patchable are never
auto-mutated. The model is only consulted when the policy does not classify the
finding, or when a patchable finding has no applicable patch but still needs a
diagnosis — and then its plan is grounded in the artifact and validated before
``PatchEngine`` sees it.
"""

from __future__ import annotations

from typing import Any

from ace.agents.remediation_agent import RemediationAgent
from ace.agents.state import RemediationAction
from ace.engine.artifact_codec import (
    ArtifactDecodeError,
    artifact_type_of,
    decode_artifact,
    policy_path_for,
)

_NOT_PATCHABLE_REASON = (
    "Policy marks this finding as not automatically patchable; "
    "a human must review and remediate it"
)


class PolicyRemediationPlanner:
    """Plans remediation from OPA patch rules first, grounded LLM second."""

    name = "policy-remediation-planner"

    def __init__(
        self,
        provider_name: str = "nebius",
        opa_client: Any = None,
        llm_agent: Any = None,
    ):
        self.provider_name = provider_name
        self.opa = opa_client
        self.llm_agent = llm_agent or RemediationAgent(provider_name)

    async def plan(
        self,
        finding: dict,
        context: dict,
        backend_scan: dict,
        retry_count: int = 0,
        artifact: dict | None = None,
    ) -> dict:
        patchable = finding.get("patchable")

        # The policy has already made the call: never mutate, never ask a model
        # to override it.
        if patchable is False:
            return _plan(
                RemediationAction.SKIP,
                _NOT_PATCHABLE_REASON,
                confidence=1.0,
                review=False,
                source="policy",
            )

        document, decode_error = _decode(artifact)
        if document is None:
            return _plan(
                RemediationAction.ESCALATE,
                _missing_artifact_reason(finding, artifact, decode_error),
                confidence=0.0,
                review=True,
                source="policy",
            )

        if patchable is True and self.opa is not None:
            policy_path = policy_path_for(artifact_type_of(artifact))
            healthy, patches = await self._policy_patches(policy_path, document)
            if patches:
                return _plan(
                    RemediationAction.PATCH,
                    "OPA policy patch rules produced this remediation",
                    confidence=1.0,
                    review=False,
                    patches=patches,
                    safety_notes="Trusted policy-authored patch.",
                    source="opa",
                )

            if healthy and await self._already_cleared(policy_path, document, finding):
                return _plan(
                    RemediationAction.SKIP,
                    "finding is no longer present in the current artifact",
                    confidence=1.0,
                    review=False,
                    source="policy",
                    already_cleared=True,
                )

        # ``patchable`` missing, or policy patches were unavailable: let the
        # grounded planner try. The graph's mutating node still escalates if the
        # artifact cannot be decoded or is absent.
        return await self.llm_agent.plan(
            finding=finding,
            context=context,
            backend_scan=backend_scan,
            retry_count=retry_count,
            artifact=document,
        )

    async def _policy_patches(
        self, policy_path: str, document: dict
    ) -> tuple[bool, list[dict]]:
        try:
            if not await self.opa.health():
                return False, []
        except Exception:  # noqa: BLE001 - an OPA probe must not break planning
            return False, []
        try:
            return True, await self.opa.evaluate_patch(policy_path, document)
        except Exception:  # noqa: BLE001 - fall back to the grounded planner
            return True, []

    async def _already_cleared(
        self, policy_path: str, document: dict, finding: dict
    ) -> bool:
        try:
            remaining = await self.opa.evaluate_deny(policy_path, document)
        except Exception:  # noqa: BLE001 - unknown means "not cleared"
            return False
        rule_id = finding.get("rule_id")
        return not any(f.get("rule_id") == rule_id for f in remaining or [])


def _decode(artifact: dict | None) -> tuple[dict | None, str]:
    if artifact is None:
        return None, "artifact not submitted"
    try:
        return decode_artifact(artifact), ""
    except ArtifactDecodeError as exc:
        return None, str(exc)


def _missing_artifact_reason(
    finding: dict, artifact: dict | None, decode_error: str
) -> str:
    name = finding.get("artifact")
    if not name:
        return "finding has no artifact reference — cannot apply a mutation"
    if artifact is None:
        return f"artifact '{name}' was not submitted with this release"
    return f"could not decode artifact '{name}': {decode_error}"


def _plan(
    action: str,
    reason: str,
    confidence: float,
    review: bool,
    patches: list[dict] | None = None,
    safety_notes: str = "",
    source: str = "policy",
    already_cleared: bool = False,
) -> dict:
    return {
        "action": action,
        "reason": reason,
        "confidence": confidence,
        "requires_human_review": review,
        "proposed_patches": list(patches or []),
        "safety_notes": safety_notes,
        "source": source,
        "already_cleared": already_cleared,
    }
