"""Scoring and grouping behaviour."""

import math

from ace_compliance.models import Finding, ScanResult, Severity
from ace_compliance.scoring import (
    DEFAULT_CONFIDENCE,
    average_confidence,
    grade_for,
    noise_pct,
    resolve_confidence,
    risk_index,
    weighted_total,
)


def _finding(rule="API-SEC-001", severity=Severity.HIGH, file="a.py", confidence=0.9):
    return Finding(
        rule_id=rule,
        severity=severity,
        file=file,
        line=1,
        title="title",
        message="message",
        confidence=confidence,
    )


def test_repeated_hits_have_diminishing_returns():
    one = weighted_total([_finding()])
    eighty = weighted_total([_finding() for _ in range(80)])
    assert eighty < one * 80
    # 1 + log2(80) is ~7.3, not 80.
    assert eighty == one * (1 + math.log2(80))
    assert risk_index([_finding() for _ in range(80)]) < 9.0


def test_many_distinct_rules_are_worse_than_one_repeated_rule():
    repeated = [_finding(rule="API-SEC-001") for _ in range(20)]
    distinct = [_finding(rule=f"API-SEC-{i:03d}") for i in range(20)]
    assert risk_index(distinct) > risk_index(repeated)


def test_risk_index_is_zero_for_no_findings():
    assert risk_index([]) == 0.0
    assert grade_for(0.0) == "A"


def test_grade_boundaries():
    assert grade_for(1.99) == "A"
    assert grade_for(2.0) == "B"
    assert grade_for(4.0) == "C"
    assert grade_for(6.0) == "D"
    assert grade_for(8.0) == "F"


def test_noise_percentage_counts_low_confidence():
    findings = [
        _finding(confidence=0.9),
        _finding(confidence=0.2),
        _finding(confidence=0.4),
        _finding(confidence=0.8),
    ]
    assert noise_pct(findings) == 50
    assert noise_pct([]) == 0


def test_confidence_defaults_and_clamps():
    assert resolve_confidence({}) == DEFAULT_CONFIDENCE
    assert resolve_confidence({"confidence": "0.25"}) == 0.25
    assert resolve_confidence({"confidence": 2.0}) == 1.0
    assert resolve_confidence({"confidence": -1}) == 0.0
    assert resolve_confidence({"confidence": "n/a"}) == DEFAULT_CONFIDENCE


def test_average_confidence():
    assert average_confidence([_finding(confidence=1.0), _finding(confidence=0.5)]) == 0.75
    assert average_confidence([]) == 0.0


def test_groupings_and_ordering():
    result = ScanResult(
        target=".",
        duration_s=1.0,
        files_scanned=2,
        findings=[
            _finding(rule="B", severity=Severity.MEDIUM, file="b.py"),
            _finding(rule="A", severity=Severity.HIGH, file="a.py"),
            _finding(rule="A", severity=Severity.HIGH, file="c.py"),
        ],
    )
    assert result.by_rule()["A"][0].file == "a.py"
    assert len(result.by_file()["a.py"]) == 1
    assert result.by_severity()[Severity.HIGH] == 2
    assert [rule for rule, _ in result.rules_by_risk()] == ["A", "B"]
    assert result.max_severity == Severity.HIGH
    assert len(result.filtered(Severity.HIGH)) == 2
