"""Validation for model-authored JSON patches.

An LLM that never sees the artifact guesses at its structure: for a Dockerfile
it proposes ``/FROM`` where the normalised document has
``/instructions/0/args``. ``PatchEngine`` has a create-on-missing fallback, so
such a patch would add a bogus top-level key, report success, and leave the
real violation untouched.

OPA patch rules are trusted and keep the existing non-strict path. This module
is only for patches proposed by the model: a patch is accepted only when its
pointer already resolves (``replace``/``remove``) or its parent resolves
(``add``), and new top-level fields are refused outright.
"""

from __future__ import annotations

from typing import Any

_VALID_OPS = frozenset({"add", "replace", "remove"})


def validate_patches(
    document: dict, patches: list[dict]
) -> tuple[list[dict], list[dict]]:
    """Split ``patches`` into ``(accepted, rejected)``.

    Rejected entries carry a ``reason`` so the audit trail can explain why a
    model's plan was not applied.
    """
    accepted: list[dict] = []
    rejected: list[dict] = []

    for patch in patches or []:
        reason = _problem_with(document, patch)
        if reason is None:
            accepted.append(patch)
        elif isinstance(patch, dict):
            rejected.append({**patch, "reason": reason})
        else:
            rejected.append({"patch": patch, "reason": reason})

    return accepted, rejected


def _problem_with(document: Any, patch: Any) -> str | None:
    if not isinstance(patch, dict):
        return "patch is not an object"

    op = str(patch.get("op") or "").strip().lower()
    if op not in _VALID_OPS:
        return f"unsupported op {op!r}"

    path = patch.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        return "path must be a JSON Pointer starting with '/'"

    keys = pointer_keys(path)
    if not keys:
        return "path must not address the document root"

    if op in ("add", "replace") and "value" not in patch:
        return f"{op} requires a value"

    if op in ("replace", "remove"):
        if not _resolves(document, keys):
            return f"path {path!r} does not exist in the artifact"
        return None

    # add
    if len(keys) == 1:
        if not isinstance(document, dict) or keys[0] not in document:
            return f"refusing to add a new top-level field {path!r}"
        return None

    if not _resolves(document, keys[:-1]):
        return f"parent of add path {path!r} does not exist in the artifact"
    return None


def pointer_keys(path: str) -> list[str]:
    """Decode a JSON Pointer into path segments (RFC 6901 unescaping)."""
    raw = path.strip("/").split("/")
    return [
        segment.replace("~1", "/").replace("~0", "~")
        for segment in raw
        if segment != ""
    ]


def _resolves(document: Any, keys: list[str]) -> bool:
    current = document
    for key in keys:
        if isinstance(current, dict):
            if key not in current:
                return False
            current = current[key]
        elif isinstance(current, list):
            try:
                index = int(key)
            except (TypeError, ValueError):
                return False
            if index < 0 or index >= len(current):
                return False
            current = current[index]
        else:
            return False
    return True
