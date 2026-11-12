"""Regression tests for the API regex scanner.

``API-SEC-021`` used to match every method named ``exec``, including Go's
parameterized ``database/sql`` calls. It must only flag ``os/exec`` and SQL
queries built by concatenation/``fmt.Sprintf``.
"""

from ace.scanners.api_regex_scanner import APIFindingsScanner


def _scan(code: str):
    return APIFindingsScanner().scan(code, "main.go", "go")


def _rule_ids(code: str):
    return [finding["rule_id"] for finding in _scan(code)]


def test_parameterized_sql_exec_is_not_flagged():
    code = 'p.db.Exec(ctx, "UPDATE things SET name = $1 WHERE id = $2", name, id)'
    assert "API-SEC-021" not in _rule_ids(code)


def test_query_row_with_placeholders_is_not_flagged():
    code = 'row := p.db.QueryRow(ctx, "SELECT id FROM things WHERE id = ?", id)'
    assert "API-SEC-021" not in _rule_ids(code)


def test_sql_exec_with_concatenation_is_flagged():
    code = 'p.db.Exec(ctx, "DELETE FROM things WHERE id = " + id)'
    assert "API-SEC-021" in _rule_ids(code)


def test_sql_exec_with_fmt_sprintf_is_flagged():
    code = 'p.db.Exec(ctx, fmt.Sprintf("DELETE FROM things WHERE id = %d", id))'
    assert "API-SEC-021" in _rule_ids(code)


def test_exec_command_is_flagged():
    assert "API-SEC-021" in _rule_ids('cmd := exec.Command("sh", "-c", input)')


def test_exec_command_context_is_flagged():
    assert "API-SEC-021" in _rule_ids('cmd := exec.CommandContext(ctx, "ls")')


def test_plain_exec_call_is_not_treated_as_shell_execution():
    assert "API-SEC-021" not in _rule_ids("exec(user_input)")


def test_findings_include_confidence():
    findings = _scan('exec.Command("ls")')
    assert findings
    assert 0.0 <= findings[0]["confidence"] <= 1.0
    assert findings[0]["confidence"] >= 0.9
