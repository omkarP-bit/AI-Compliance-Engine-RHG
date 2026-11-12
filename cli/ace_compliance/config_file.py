"""Read and write the repo-local ``.ace.yml`` suppression file.

Format::

    suppressions:
      - rule_id: API-SEC-021
        file: services/app/db.go   # optional: only this file
        reason: "parameterized SQL, not shell exec"
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

CONFIG_NAME = ".ace.yml"


class ConfigError(ValueError):
    """Raised when ``.ace.yml`` exists but is not a valid ACE config."""


@dataclass(frozen=True)
class Suppression:
    rule_id: str
    file: str | None = None
    reason: str | None = None

    def matches(self, rule_id: str, filename: str) -> bool:
        if self.rule_id != rule_id:
            return False
        if not self.file:
            return True
        wanted = _normalize_path(self.file)
        actual = _normalize_path(filename)
        return (
            actual == wanted
            or actual.endswith("/" + wanted)
            or wanted.endswith("/" + actual)
        )

    def as_dict(self) -> dict[str, str]:
        data = {"rule_id": self.rule_id}
        if self.file:
            data["file"] = self.file
        if self.reason:
            data["reason"] = self.reason
        return data


def _normalize_path(value: str) -> str:
    normalized = value.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def find_config_path(start: Path | None = None) -> Path | None:
    """Nearest ``.ace.yml`` in ``start`` or any parent directory."""
    current = (start or Path.cwd()).resolve()
    for directory in (current, *current.parents):
        candidate = directory / CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def config_path_for_write(start: Path | None = None) -> Path:
    """Write to an existing config, else ``$CWD/.ace.yml``."""
    return find_config_path(start) or (Path(start or Path.cwd()) / CONFIG_NAME)


def load_config(path: Path | None = None) -> dict[str, Any]:
    """Load and shape-check ``.ace.yml``; an absent file yields ``{}``."""
    resolved = path or find_config_path()
    if resolved is None or not resolved.is_file():
        return {}
    try:
        data = yaml.safe_load(resolved.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{resolved}: invalid YAML ({exc})") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{resolved}: expected a mapping at the top level")
    return data


def validate_config(path: Path | None = None) -> list[str]:
    """Return human-readable problems with the config (empty means valid)."""
    resolved = path or find_config_path()
    if resolved is None:
        return []
    try:
        data = load_config(resolved)
    except ConfigError as exc:
        return [str(exc)]
    if not resolved.is_file():
        return [f"{resolved}: not found"]

    problems: list[str] = []
    suppressions = data.get("suppressions", [])
    if not isinstance(suppressions, list):
        return [f"{resolved}: 'suppressions' must be a list"]
    for index, entry in enumerate(suppressions, 1):
        if not isinstance(entry, dict):
            problems.append(f"suppression #{index} must be a mapping")
            continue
        rule_id = entry.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            problems.append(f"suppression #{index} is missing 'rule_id'")
        file_value = entry.get("file")
        if file_value is not None and not isinstance(file_value, str):
            problems.append(f"suppression #{index} 'file' must be a string")
        reason = entry.get("reason")
        if reason is not None and not isinstance(reason, str):
            problems.append(f"suppression #{index} 'reason' must be a string")
    return problems


def load_suppressions(path: Path | None = None) -> list[Suppression]:
    """Load suppression entries, raising :class:`ConfigError` when malformed."""
    data = load_config(path)
    raw_entries = data.get("suppressions", [])
    if not isinstance(raw_entries, list):
        raise ConfigError("'suppressions' must be a list")

    suppressions: list[Suppression] = []
    for entry in raw_entries:
        if not isinstance(entry, dict):
            raise ConfigError("each suppression must be a mapping")
        rule_id = entry.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ConfigError("each suppression needs a non-empty 'rule_id'")
        filename = entry.get("file")
        reason = entry.get("reason")
        suppressions.append(
            Suppression(
                rule_id=rule_id.strip(),
                file=filename.strip() if isinstance(filename, str) else None,
                reason=reason.strip() if isinstance(reason, str) else None,
            )
        )
    return suppressions


def is_suppressed(
    rule_id: str,
    filename: str,
    suppressions: Iterable[Suppression],
) -> bool:
    return any(s.matches(rule_id, filename) for s in suppressions)


def add_suppression(
    rule_id: str,
    *,
    file: str | None = None,
    reason: str | None = None,
    path: Path | None = None,
) -> tuple[Path, Suppression, bool]:
    """Add a suppression, creating ``.ace.yml`` when needed.

    Returns ``(path, suppression, created)`` where ``created`` is ``False``
    when an equivalent entry already existed.
    """
    target = path or config_path_for_write()
    data = load_config(target) if target.is_file() else {}
    entries = data.get("suppressions")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise ConfigError(f"{target}: 'suppressions' must be a list")

    suppression = Suppression(
        rule_id=rule_id.strip(),
        file=file.strip() if file else None,
        reason=reason.strip() if reason else None,
    )
    for entry in entries:
        if (
            isinstance(entry, dict)
            and entry.get("rule_id") == suppression.rule_id
            and (entry.get("file") or None) == suppression.file
        ):
            return target, suppression, False

    entries.append(suppression.as_dict())
    data["suppressions"] = entries
    target.write_text(yaml.safe_dump(data, sort_keys=False))
    return target, suppression, True
