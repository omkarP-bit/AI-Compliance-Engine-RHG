"""Redact secret-looking values before artifact content reaches an LLM.

Grounding the planner in the artifact is what makes its pointers trustworthy,
but the artifact can contain credentials. Secret *values* must never be sent to
a third-party model, so both secret-named keys and inline ``KEY=value`` pairs
are masked first. The shape of the document is preserved: the model still sees
that the field exists, just not its value.
"""

from __future__ import annotations

import re

REDACTED = "***REDACTED***"

_SECRET_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|authorization)",
    re.IGNORECASE,
)

# ``DB_PASSWORD=hunter2`` inside a Dockerfile arg or env string.
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|"
    r"ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s\"']+)"
)


def redact_document(value):
    """Return a copy of ``value`` with secret-looking content masked."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if isinstance(item, str) and _SECRET_KEY_RE.search(str(key)):
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_document(item)
        return redacted

    if isinstance(value, list):
        return [redact_document(item) for item in value]

    if isinstance(value, str):
        return _INLINE_SECRET_RE.sub(r"\1=" + REDACTED, value)

    return value
