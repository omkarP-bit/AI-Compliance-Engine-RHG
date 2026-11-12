"""Translate server payloads into :class:`ScanResult` and back to JSON.

JSON output is additive: every key the server returned is preserved verbatim
(including ``risk_score``), and new keys are appended.
"""

from __future__ import annotations

import copy
from typing import Any, Iterable

from ace_compliance.config_file import Suppression, is_suppressed
from ace_compliance.models import Finding, ScanResult
from ace_compliance.scoring import low_confidence_count, noise_pct


def build_scan_result(
    payload: dict[str, Any],
    *,
    target: str,
    files_scanned: int,
    duration_s: float,
    environment: str = "production",
    suppressions: Iterable[Suppression] = (),
) -> ScanResult:
    """Normalize a server response and apply local suppressions."""
    suppressions = list(suppressions)
    kept: list[Finding] = []
    suppressed: list[Finding] = []

    for raw in payload.get("findings") or []:
        finding = Finding.from_api(raw)
        if is_suppressed(finding.rule_id, finding.file, suppressions):
            suppressed.append(finding)
        else:
            kept.append(finding)

    return ScanResult(
        target=target,
        duration_s=duration_s,
        files_scanned=files_scanned,
        findings=kept,
        suppressed_findings=suppressed,
        environment=environment,
        raw=copy.deepcopy(payload),
    )


def finding_to_json(finding: Finding) -> dict[str, Any]:
    """One finding with its original keys plus ``confidence``."""
    data = copy.deepcopy(finding.raw)
    data.setdefault("rule_id", finding.rule_id)
    data.setdefault("severity", finding.severity.name)
    data.setdefault("file", finding.file)
    data.setdefault("artifact", finding.file)
    if finding.line:
        data.setdefault("line_number", finding.line)
        data.setdefault("line", finding.line)
    data.setdefault("message", finding.message)
    data.setdefault("title", finding.title)
    if finding.snippet:
        data.setdefault("snippet", finding.snippet)
    if finding.fix:
        data.setdefault("recommendation", finding.fix)
    data["confidence"] = round(finding.confidence, 4)
    return data


def to_json_dict(result: ScanResult) -> dict[str, Any]:
    """Backward-compatible JSON view of a scan result.

    ``risk_score`` (server value) is untouched. ``findings`` no longer contains
    findings suppressed by ``.ace.yml``; those move to the additive
    ``suppressed_findings`` list.
    """
    data = copy.deepcopy(result.raw)
    data["findings"] = [finding_to_json(f) for f in result.findings]
    if result.suppressed_findings:
        data["suppressed_findings"] = [
            finding_to_json(f) for f in result.suppressed_findings
        ]
    data["suppressed"] = result.suppressed
    data["grade"] = result.grade
    data["risk_index"] = result.risk_index
    data["noise"] = {
        "low_confidence": low_confidence_count(result.findings),
        "percent": noise_pct(result.findings),
    }
    return data
