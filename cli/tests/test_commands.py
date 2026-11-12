"""End-to-end command behaviour for the new scan flags and commands."""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import yaml
from ace_compliance.cli import cli
from click.testing import CliRunner

FINDINGS = [
    {
        "rule_id": "API-SEC-021",
        "severity": "HIGH",
        "message": "os/exec command execution",
        "file": "services/high1.go",
        "line_number": 1,
        "snippet": 'exec.Command("ls")',
        "recommendation": "Use an argument list.",
        "confidence": 0.95,
    },
    {
        "rule_id": "API-SEC-021",
        "severity": "HIGH",
        "message": "os/exec command execution",
        "file": "services/high2.go",
        "line_number": 2,
        "snippet": 'exec.Command("pwd")',
        "recommendation": "Use an argument list.",
        "confidence": 0.95,
    },
    {
        "rule_id": "API-SEC-021",
        "severity": "HIGH",
        "message": "os/exec command execution",
        "file": "services/high3.go",
        "line_number": 3,
        "snippet": 'exec.Command("id")',
        "recommendation": "Use an argument list.",
        "confidence": 0.95,
    },
    {
        "rule_id": "API-SEC-074",
        "severity": "MEDIUM",
        "message": "Directory traversal pattern detected",
        "file": "services/medium.py",
        "line_number": 4,
        "snippet": 'path = "../../etc/passwd"',
        "recommendation": "Normalize paths.",
        "confidence": 0.3,
    },
]

PAYLOAD = {
    "scan_id": "scan-1",
    "pipeline_id": "cli-scan",
    "risk_score": 7.5,
    "overall_severity": "HIGH",
    "findings": FINDINGS,
}


def _client(payload=None):
    client = MagicMock()
    response = MagicMock(
        status_code=200,
        json=lambda: payload if payload is not None else PAYLOAD,
        raise_for_status=lambda: None,
        text="",
    )
    client.return_value.__aenter__.return_value.post = AsyncMock(return_value=response)
    return client


def _artifact(tmp_path):
    path = tmp_path / "deploy.yaml"
    path.write_text("apiVersion: v1\nkind: Pod\n")
    return path


def _scan(runner, tmp_path, *args):
    path = _artifact(tmp_path)
    with patch("ace_compliance.cli.httpx.AsyncClient", _client()):
        return runner.invoke(cli, ["scan", str(path), "--profile", "local", *args])


def test_fail_on_defaults_to_never(tmp_path):
    result = _scan(CliRunner(), tmp_path)
    assert result.exit_code == 0


def test_fail_on_high_exits_one(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--fail-on", "high")
    assert result.exit_code == 1


def test_fail_on_accepts_legacy_uppercase(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--fail-on", "HIGH")
    assert result.exit_code == 1


def test_fail_on_critical_allows_high_findings(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--fail-on", "critical")
    assert result.exit_code == 0


def test_min_severity_hides_lower_findings(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--min-severity", "high")
    assert result.exit_code == 0
    assert "services/medium.py" not in result.output


def test_expand_shows_every_occurrence(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--expand", "API-SEC-021")
    assert result.exit_code == 0
    assert "services/high3.go" in result.output
    assert "and 0 more" not in result.output


def test_group_by_file(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--group-by", "file")
    assert result.exit_code == 0
    assert "grouped by file" in result.output


def test_quiet_summary_keeps_legacy_fields(tmp_path):
    path = _artifact(tmp_path)
    with patch("ace_compliance.cli.httpx.AsyncClient", _client()):
        result = CliRunner().invoke(
            cli, ["-q", "--profile", "local", "scan", str(path)]
        )
    assert result.exit_code == 0
    assert "risk=7.5/10 findings=4" in result.output


def test_json_is_backward_compatible(tmp_path):
    result = _scan(CliRunner(), tmp_path, "--output", "json")
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["scan_id"] == "scan-1"
    assert data["risk_score"] == 7.5
    assert data["overall_severity"] == "HIGH"
    assert data["grade"] in {"A", "B", "C", "D", "F"}
    assert "risk_index" in data
    assert data["noise"]["percent"] == 25
    assert all("confidence" in finding for finding in data["findings"])


def test_suppressions_are_counted_but_not_listed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".ace.yml").write_text(
        yaml.safe_dump({"suppressions": [{"rule_id": "API-SEC-021"}]})
    )
    result = _scan(CliRunner(), tmp_path)
    assert result.exit_code == 0
    assert "3 finding(s) suppressed by .ace.yml" in result.output
    assert "services/high1.go" not in result.output


def test_suppressions_are_reported_in_json(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".ace.yml").write_text(
        yaml.safe_dump({"suppressions": [{"rule_id": "API-SEC-021"}]})
    )
    result = _scan(CliRunner(), tmp_path, "--output", "json")
    data = json.loads(result.output)
    assert data["suppressed"] == 3
    assert [f["rule_id"] for f in data["findings"]] == ["API-SEC-074"]
    assert len(data["suppressed_findings"]) == 3


def test_fail_on_ignores_suppressed_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".ace.yml").write_text(
        yaml.safe_dump({"suppressions": [{"rule_id": "API-SEC-021"}]})
    )
    result = _scan(CliRunner(), tmp_path, "--fail-on", "high")
    assert result.exit_code == 0


def test_ignore_writes_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        cli,
        ["ignore", "API-SEC-021", "--file", "services/db.go", "--reason", "parameterized"],
    )
    assert result.exit_code == 0
    data = yaml.safe_load((tmp_path / ".ace.yml").read_text())
    assert data["suppressions"] == [
        {
            "rule_id": "API-SEC-021",
            "file": "services/db.go",
            "reason": "parameterized",
        }
    ]


def test_ignore_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    runner.invoke(cli, ["ignore", "API-SEC-021"])
    runner.invoke(cli, ["ignore", "API-SEC-021"])
    data = yaml.safe_load((tmp_path / ".ace.yml").read_text())
    assert len(data["suppressions"]) == 1


def test_explain_text_and_json():
    runner = CliRunner()
    text = runner.invoke(cli, ["explain", "API-SEC-021"])
    assert text.exit_code == 0
    assert "os/exec" in text.output
    assert "How to fix" in text.output

    as_json = runner.invoke(cli, ["explain", "API-SEC-021", "--output", "json"])
    assert as_json.exit_code == 0
    data = json.loads(as_json.output)
    assert data["rule_id"] == "API-SEC-021"
    assert "why" in data and "fix" in data and "suppress" in data


def test_dashboard_command_uses_rich_layout(tmp_path):
    path = _artifact(tmp_path)
    with patch("ace_compliance.cli.httpx.AsyncClient", _client()):
        result = CliRunner().invoke(
            cli, ["dashboard", str(path), "--profile", "local", "--no-color"]
        )
    assert result.exit_code == 0
    assert "Top rules" in result.output
    assert "Hot files" in result.output
    assert "\x1b[" not in result.output


def _doctor(runner, monkeypatch, tmp_path, probe_ok=True):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ACE_API_KEY", "ace_sk_test")
    with patch(
        "ace_compliance.doctor_cli._probe",
        return_value=(probe_ok, "HTTP 200" if probe_ok else "unreachable"),
    ):
        return runner.invoke(
            cli, ["doctor", "--profile", "local", "--output", "json"]
        )


def test_doctor_ok_with_mocked_services(monkeypatch, tmp_path):
    result = _doctor(CliRunner(), monkeypatch, tmp_path)
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["ok"] is True
    names = {check["name"] for check in data["checks"]}
    assert {"ACE service", "RHG service", "API key", ".ace.yml"} <= names


def test_doctor_fails_when_service_is_down(monkeypatch, tmp_path):
    result = _doctor(CliRunner(), monkeypatch, tmp_path, probe_ok=False)
    assert result.exit_code == 1
    assert json.loads(result.output)["ok"] is False


def test_doctor_fails_without_api_key(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ACE_API_KEY", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("ace_compliance.doctor_cli._probe", return_value=(True, "HTTP 200")):
        result = CliRunner().invoke(cli, ["doctor", "--profile", "local"])
    assert result.exit_code == 1
    assert "API key" in result.output


def test_doctor_reports_invalid_config(monkeypatch, tmp_path):
    (tmp_path / ".ace.yml").write_text("suppressions: not-a-list\n")
    result = _doctor(CliRunner(), monkeypatch, tmp_path)
    assert result.exit_code == 1
    data = json.loads(result.output)
    config = next(check for check in data["checks"] if check["name"] == ".ace.yml")
    assert config["ok"] is False
