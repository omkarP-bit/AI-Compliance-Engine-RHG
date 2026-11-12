"""``.ace.yml`` loading, validation, and suppression matching."""

import pytest
import yaml
from ace_compliance.config_file import (
    ConfigError,
    Suppression,
    add_suppression,
    load_suppressions,
    validate_config,
)


def test_suppression_matches_repo_relative_and_absolute_paths():
    suppression = Suppression(rule_id="API-SEC-021", file="/repo/services/app/db.go")
    assert suppression.matches("API-SEC-021", "services/app/db.go")
    assert suppression.matches("API-SEC-021", "./services/app/db.go")
    assert not suppression.matches("API-SEC-021", "services/app/other.go")
    assert not suppression.matches("API-SEC-074", "services/app/db.go")


def test_unscoped_suppression_matches_every_file():
    suppression = Suppression(rule_id="API-SEC-021")
    assert suppression.matches("API-SEC-021", "anything/at/all.go")


def test_load_suppressions_and_validate(tmp_path):
    path = tmp_path / ".ace.yml"
    path.write_text(
        yaml.safe_dump(
            {
                "suppressions": [
                    {"rule_id": "API-SEC-021", "file": "db.go", "reason": "parameterized"}
                ]
            }
        )
    )
    assert validate_config(path) == []
    suppressions = load_suppressions(path)
    assert suppressions[0].rule_id == "API-SEC-021"
    assert suppressions[0].reason == "parameterized"


def test_invalid_config_is_reported(tmp_path):
    path = tmp_path / ".ace.yml"
    path.write_text("suppressions: nope\n")
    assert validate_config(path)
    with pytest.raises(ConfigError):
        load_suppressions(path)


def test_add_suppression_creates_file(tmp_path):
    path, suppression, created = add_suppression(
        "API-SEC-021", file="db.go", reason="safe", path=tmp_path / ".ace.yml"
    )
    assert created is True
    assert path.is_file()
    assert suppression.rule_id == "API-SEC-021"
    _, _, again = add_suppression("API-SEC-021", file="db.go", path=path)
    assert again is False
