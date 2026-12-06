"""Remediation agent — proposes a remediation plan for a single finding.

Proposes only. Applying the mutation is :class:`~ace.mutator.patch_engine.PatchEngine`'s
job, and no patch leaves this module.

When the graph supplies the normalised artifact, the prompt is grounded in it
and every model-authored patch is validated against its actual structure before
it can reach ``PatchEngine``. OPA-authored patches never pass through here.
"""

from __future__ import annotations

import json
from typing import Any

from ace.agents.json_utils import extract_json_object
from ace.agents.patch_validation import validate_patches
from ace.agents.redaction import redact_document
from ace.agents.state import RemediationAction
from ace.llm.base import LLMMessage
from ace.llm.provider import get_provider

SYSTEM_PROMPT = """You are a DevSecOps remediation engineer.
Given a compliance finding, its context and the normalised artifact, propose a
safe remediation strategy. You do NOT apply the mutation — you propose it.
PatchEngine applies it. OPA is the policy authority; do not invent policy.
Return ONLY valid JSON — no markdown, no explanation outside the JSON."""

#: Keep the grounded artifact prompt bounded for very large manifests.
_MAX_ARTIFACT_CHARS = 6000

_ESCALATE_FALLBACK = {
    "action": RemediationAction.ESCALATE,
    "reason": "Agent response could not be parsed — escalating to human review",
    "confidence": 0.0,
    "requires_human_review": True,
    "proposed_patches": [],
    "safety_notes": "No plan produced; a human must remediate this finding.",
}


class RemediationAgent:
    """Plans a contextually safe remediation for one finding."""

    name = "remediation-agent"

    def __init__(self, provider_name: str = "nebius"):
        self.provider_name = provider_name
        self.llm = get_provider(provider_name)

    async def plan(
        self,
        finding: dict,
        context: dict,
        backend_scan: dict,
        retry_count: int = 0,
        artifact: dict | None = None,
    ) -> dict:
        """Return a structured remediation plan for ``finding``.

        ``artifact`` is the OPA-normalised document the finding's JSON Pointer
        paths resolve against. When supplied, the model sees it (with secrets
        redacted) and its patches are validated against it.

        Never raises: a failed or unparseable response escalates rather than
        silently proposing a half-formed patch.
        """
        messages = [
            LLMMessage(role="system", content=SYSTEM_PROMPT),
            LLMMessage(
                role="user",
                content=self._build_prompt(
                    finding, context, backend_scan, retry_count, artifact
                ),
            ),
        ]
        try:
            resp = await self.llm.complete(messages, max_tokens=1024, temperature=0.15)
        except Exception as exc:  # noqa: BLE001 - reasoning must never break the gate
            return {**_ESCALATE_FALLBACK, "reason": f"LLM unavailable: {exc}"}
        return self._parse(resp.content, artifact)

    def _build_prompt(
        self,
        finding: dict,
        context: dict,
        backend_scan: dict,
        retry_count: int,
        artifact: dict | None = None,
    ) -> str:
        retry_note = (
            f"\nPrevious attempt #{retry_count} failed. Propose a different safe remediation."
            if retry_count > 0
            else ""
        )
        return f"""OPA finding:
Rule:     {finding.get('rule_id')}
Severity: {finding.get('severity')}
Message:  {finding.get('message')}
Artifact: {finding.get('artifact')}

Context (from Context Agent):
{json.dumps(context or {}, indent=2, default=str)}

Backend profile:
Language:     {backend_scan.get('language')}
Port bindings:{backend_scan.get('port_bindings', [])}
Env vars:     {backend_scan.get('env_vars_used', [])}
Routes:       {backend_scan.get('routes', [])}
{retry_note}
{self._artifact_section(artifact)}

Propose a remediation. Return JSON:
{{
  "action":               "PATCH" | "SKIP" | "ESCALATE",
  "reason":               "why this remediation is safe in this context",
  "confidence":           0.0-1.0,
  "requires_human_review": true | false,
  "proposed_patches":     [
    {{"op": "replace|add|remove", "path": "/json/patch/path", "value": <value>}}
  ],
  "safety_notes":         "any caveats the verification agent should check"
}}"""

    @staticmethod
    def _artifact_section(artifact: dict | None) -> str:
        if artifact is None:
            return (
                "Artifact document: not available. Do not guess its structure; "
                "prefer ESCALATE over an invented path."
            )

        rendered = json.dumps(redact_document(artifact), indent=2, default=str)
        if len(rendered) > _MAX_ARTIFACT_CHARS:
            rendered = rendered[:_MAX_ARTIFACT_CHARS] + "\n... (truncated)"
        return f"""Artifact under review (OPA-normalised, secret values redacted):
{rendered}

Patch rules:
- Use JSON Pointer paths into the artifact above.
- replace/remove may only target a path that already exists.
- add may only create a field under an existing parent.
- Do not invent new top-level fields or fabricate values (including image
  digests). Use the smallest change that fixes this finding."""

    def _parse(self, content: str, artifact: dict | None = None) -> dict:
        parsed = extract_json_object(content)
        if parsed is None:
            return dict(_ESCALATE_FALLBACK)

        action = str(parsed.get("action") or RemediationAction.ESCALATE).upper()
        if action not in (
            RemediationAction.PATCH,
            RemediationAction.SKIP,
            RemediationAction.ESCALATE,
        ):
            action = RemediationAction.ESCALATE

        patches = [p for p in (parsed.get("proposed_patches") or []) if isinstance(p, dict)]
        rejected: list[dict] = []
        if artifact is not None:
            patches, rejected = validate_patches(artifact, patches)

        reason = parsed.get("reason", "")
        safety_notes = parsed.get("safety_notes", "")
        if rejected:
            rejected_paths = ", ".join(
                str(p.get("path", "<no path>")) for p in rejected
            )
            safety_notes = (
                f"{safety_notes} Rejected invalid patch paths: {rejected_paths}."
            ).strip()

        if action == RemediationAction.PATCH and not patches:
            # A PATCH with nothing applicable is not actionable — treat as
            # escalate rather than committing a no-op and reporting success.
            action = RemediationAction.ESCALATE
            parsed["requires_human_review"] = True
            if rejected:
                reason = (
                    f"{reason} — the proposed patches do not resolve against the "
                    "artifact and were rejected"
                ).strip(" —")

        return {
            "action": action,
            "reason": reason,
            "confidence": _coerce_float(parsed.get("confidence"), 0.5),
            "requires_human_review": bool(parsed.get("requires_human_review", True)),
            "proposed_patches": patches,
            "safety_notes": safety_notes,
        }


def _coerce_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
