"""Balanced JSON-object extraction for free-form model output.

Models routinely wrap the object they were asked for in a sentence, a fenced
code block, or both. A single greedy ``re.search(r"\\{.*\\}")`` extracts the
wrong span as soon as the prose contains a brace (or the model emits more than
one object), and then the whole plan is discarded as unparseable.

This extractor scans for a balanced ``{...}`` span, ignoring braces inside JSON
strings, and returns the first candidate that parses as a JSON object. It is
shared by every agent that asks the model for JSON so the three parsers cannot
drift apart again.
"""

from __future__ import annotations

import json


def extract_json_object(content: str | None) -> dict | None:
    """Return the first balanced, parseable JSON object in ``content``.

    Returns ``None`` when there is no parseable object. Nested objects and
    braces inside string literals are handled; surrounding prose, markdown
    fences and additional objects are ignored.
    """
    text = content or ""
    for start, char in enumerate(text):
        if char != "{":
            continue

        candidate = _balanced_span(text, start)
        if candidate is None:
            continue

        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            # The span was balanced but not valid JSON (e.g. ``{not json}``).
            # Keep scanning: a later object may still be usable.
            continue

        if isinstance(parsed, dict):
            return parsed

    return None


def _balanced_span(text: str, start: int) -> str | None:
    """Return the substring from ``start`` through its matching ``}``."""
    depth = 0
    in_string = False
    escaped = False

    for index in range(start, len(text)):
        char = text[index]

        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue

        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]

    return None
