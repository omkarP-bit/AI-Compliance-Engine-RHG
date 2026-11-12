"""Rich rendering tests using ``Console(record=True)``/``export_text()``."""

import io

from ace_compliance import ui
from ace_compliance.models import Finding, ScanResult, Severity
from ace_compliance.rule_docs import explain
from rich.console import Console


def _finding(rule, severity, file, line=1, confidence=0.9, fix="Fix it."):
    return Finding(
        rule_id=rule,
        severity=severity,
        file=file,
        line=line,
        title=f"{rule} title",
        message="message",
        snippet=f"code for {rule}",
        fix=fix,
        confidence=confidence,
    )


def _result():
    findings = [
        _finding("API-SEC-021", Severity.HIGH, "app/db.go", 10, 0.95),
        _finding("API-SEC-021", Severity.HIGH, "app/db.go", 11, 0.95),
        _finding("API-SEC-021", Severity.HIGH, "app/db.go", 12, 0.95),
        _finding("API-SEC-074", Severity.MEDIUM, "app/path.py", 4, 0.3),
        _finding("CIS-K8S-5.2.1", Severity.HIGH, "k8s/deploy.yaml", 7, 0.9),
    ]
    return ScanResult(
        target=".",
        duration_s=1.2,
        files_scanned=9,
        findings=findings,
        raw={"risk_score": 7.5, "overall_severity": "HIGH"},
    )


def _console(width=120):
    buffer = io.StringIO()
    console = Console(file=buffer, width=width, no_color=True)
    return console, buffer


def test_banner_contains_tool_and_version():
    console, buffer = _console()
    console.print(ui.banner("9.9.9"))
    assert "ACE" in buffer.getvalue()
    assert "v9.9.9" in buffer.getvalue()


def test_rules_table_shows_hits_and_confidence():
    console, buffer = _console()
    console.print(ui.rules_table(_result()))
    output = buffer.getvalue()
    assert "API-SEC-021" in output
    assert "3" in output
    assert "95%" in output
    assert "HIGH" in output


def test_tree_is_grouped_and_truncated():
    console, buffer = _console()
    console.print(ui.findings_tree(_result()))
    output = buffer.getvalue()
    assert "grouped by rule" in output
    assert "app/db.go:10" in output
    assert "app/db.go:11" in output
    assert "app/db.go:12" not in output
    assert "… and 1 more" in output
    assert "ace scan --expand API-SEC-021" in output
    assert "fix: Fix it." in output


def test_tree_expand_shows_every_occurrence():
    console, buffer = _console()
    console.print(ui.findings_tree(_result(), expand="API-SEC-021"))
    output = buffer.getvalue()
    assert "app/db.go:12" in output
    assert "and 1 more" not in output


def test_tree_can_group_by_file():
    console, buffer = _console()
    console.print(ui.findings_tree(_result(), group_by="file"))
    output = buffer.getvalue()
    assert "grouped by file" in output
    assert "app/db.go" in output


def test_min_severity_filters_rendered_findings():
    console, buffer = _console()
    console.print(ui.findings_tree(_result(), Severity.HIGH))
    output = buffer.getvalue()
    assert "path.py" not in output
    assert "deploy.yaml" in output


def test_next_steps_mentions_false_positives():
    console, buffer = _console()
    console.print(ui.next_steps(_result()))
    output = buffer.getvalue()
    assert "ace explain API-SEC-021" in output
    assert "ace ignore API-SEC-074" in output
    assert "ace agent --backend-path ." in output


def test_dashboard_renders_at_narrow_width():
    console, buffer = _console(80)
    ui.render_dashboard(console, _result(), version="1.0.0")
    output = buffer.getvalue()
    assert "Top rules" in output
    assert "Hot files" in output
    assert "Next steps" in output


def test_dashboard_renders_wide_layout():
    console, buffer = _console(150)
    ui.render_dashboard(console, _result(), version="1.0.0")
    output = buffer.getvalue()
    assert "Top rules" in output
    assert "Hot files" in output
    assert "Risk" in output


def test_explain_renderer_has_all_sections():
    console, buffer = _console()
    ui.render_explain(console, explain("API-SEC-021"), version="1.0.0")
    output = buffer.getvalue()
    assert "Why it fires" in output
    assert "How to fix" in output
    assert "How to suppress" in output
    assert "ace ignore API-SEC-021" in output


def test_scan_progress_is_disabled_when_asked():
    console, _ = _console()
    assert ui.scan_progress(console, False) is None
    terminal = Console(file=io.StringIO(), force_terminal=True, width=80)
    assert ui.scan_progress(terminal, True) is not None
    assert ui.scan_progress(terminal, False) is None
