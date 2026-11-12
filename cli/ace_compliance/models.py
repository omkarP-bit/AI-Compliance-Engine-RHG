"""Domain models for CLI scan results.

The server returns a flat ``dict``. The CLI turns it into typed objects so the
renderers and scoring code never have to guess between ``file``/``artifact`` or
``line``/``line_number``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Iterable


class Severity(IntEnum):
    """Severity ordered so ``a >= b`` means "at least as severe as"."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any, default: "Severity | None" = None) -> "Severity":
        """Parse a severity from an enum, string, or number.

        Unknown ``None`` values fall back to ``default`` (or ``INFO``) so a
        malformed server field can never crash the report.
        """
        if isinstance(value, cls):
            return value
        if isinstance(value, Severity):
            return value
        if isinstance(value, (int, float)):
            return cls(max(cls.INFO, min(cls.CRITICAL, int(value))))
        if isinstance(value, str):
            text = value.strip().upper()
            if text.endswith("S"):
                text = text[:-1]
            for member in cls:
                if member.name == text:
                    return member
            aliases = {
                "WARN": cls.MEDIUM,
                "WARNING": cls.MEDIUM,
                "ERROR": cls.HIGH,
                "NONE": cls.INFO,
                "UNKNOWN": cls.INFO,
            }
            if text in aliases:
                return aliases[text]
        return default if default is not None else cls.INFO

    @property
    def label(self) -> str:
        return self.name


_LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".rs": "rust",
    ".php": "php",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".tf": "hcl",
    ".sh": "bash",
}


def guess_language(filename: str) -> str:
    """Best-effort lexer name for syntax-highlighted snippets."""
    return _LANGUAGE_BY_SUFFIX.get(Path(filename).suffix.lower(), "text")


@dataclass(frozen=True)
class Finding:
    """A single normalized finding."""

    rule_id: str
    severity: Severity
    file: str
    line: int
    title: str
    message: str
    snippet: str = ""
    fix: str = ""
    category: str = "security"
    confidence: float = 0.9  # TODO: drop the default when every scanner emits one.
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> "Finding":
        """Normalize one server finding.

        The server has used several key spellings over time (``artifact`` vs
        ``file``, ``line`` vs ``line_number``, ``recommendation`` vs
        ``remediation``); accept all of them.
        """
        from ace_compliance.scoring import resolve_confidence

        rule_id = str(data.get("rule_id") or data.get("id") or "UNKNOWN")
        title = str(
            data.get("title")
            or data.get("message")
            or data.get("description")
            or rule_id
        )
        message = str(data.get("message") or data.get("description") or title)
        line = data.get("line_number") or data.get("line") or 0
        try:
            line_number = int(line)
        except (TypeError, ValueError):
            line_number = 0

        return cls(
            rule_id=rule_id,
            severity=Severity.parse(data.get("severity")),
            file=str(data.get("file") or data.get("artifact") or data.get("path") or "<unknown>"),
            line=line_number,
            title=title,
            message=message,
            snippet=str(data.get("snippet") or data.get("code_snippet") or ""),
            fix=str(
                data.get("recommendation")
                or data.get("remediation")
                or data.get("fix")
                or ""
            ),
            category=str(data.get("category") or "security"),
            confidence=resolve_confidence(data),
            raw=dict(data),
        )

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file

    @property
    def language(self) -> str:
        return guess_language(self.file)

    @property
    def is_low_confidence(self) -> bool:
        return self.confidence < 0.5


@dataclass
class ScanResult:
    """A normalized scan, including the raw server payload for JSON output."""

    target: str
    duration_s: float
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    environment: str = "production"
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    # -- groupings ---------------------------------------------------------
    def by_severity(self) -> Counter[Severity]:
        return Counter(f.severity for f in self.findings)

    def by_rule(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.rule_id, []).append(finding)
        return grouped

    def by_file(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.file, []).append(finding)
        return grouped

    def by_severity_group(self) -> dict[Severity, list[Finding]]:
        grouped: dict[Severity, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.severity, []).append(finding)
        return grouped

    # -- derived values ----------------------------------------------------
    @property
    def suppressed(self) -> int:
        return len(self.suppressed_findings)

    @property
    def server_risk_score(self) -> float | None:
        value = self.raw.get("risk_score")
        try:
            return round(float(value), 2) if value is not None else None
        except (TypeError, ValueError):
            return None

    @property
    def risk_index(self) -> float:
        from ace_compliance.scoring import risk_index

        return risk_index(self.findings)

    @property
    def grade(self) -> str:
        from ace_compliance.scoring import grade_for

        return grade_for(self.risk_index)

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    @property
    def low_confidence_count(self) -> int:
        return sum(1 for f in self.findings if f.is_low_confidence)

    @property
    def noise_pct(self) -> int:
        from ace_compliance.scoring import noise_pct

        return noise_pct(self.findings)

    def filtered(self, min_severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= min_severity]

    def rules_by_risk(self) -> list[tuple[str, list[Finding]]]:
        """Rule groups ordered by worst severity, then number of hits."""
        return sorted(
            self.by_rule().items(),
            key=lambda item: (
                -max(f.severity for f in item[1]),
                -len(item[1]),
                item[0],
            ),
        )

    def files_by_risk(self) -> list[tuple[str, list[Finding]]]:
        return sorted(
            self.by_file().items(),
            key=lambda item: (
                -max(f.severity for f in item[1]),
                -len(item[1]),
                item[0],
            ),
        )


def severity_counts(findings: Iterable[Finding]) -> Counter[Severity]:
    return Counter(f.severity for f in findings)
