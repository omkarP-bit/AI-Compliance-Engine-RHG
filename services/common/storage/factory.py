from __future__ import annotations

import os

from .base import StorageBackend

_cached: StorageBackend | None = None

_SUPPORTED_BACKENDS = {"dynamodb", "postgres", "postgresql", "file", "local", "json"}


def get_storage_backend() -> StorageBackend:
    """Return the process-wide storage backend.

    Selection order (when ``STORAGE_BACKEND`` is not set explicitly):

    1. ``dynamodb`` inside AWS Lambda.
    2. ``file`` when ``ACE_LOCAL_STORE`` is set (tests/dev isolation wins over
       any inherited ``DATABASE_URL``).
    3. ``postgres`` when ``DATABASE_URL`` is configured.
    4. ``file`` as the local fallback so the CLI/services work out of the box.
    """
    global _cached
    if _cached is not None:
        return _cached

    backend = os.environ.get("STORAGE_BACKEND", "").strip().lower()

    if not backend:
        if os.environ.get("AWS_LAMBDA_FUNCTION_NAME") or os.environ.get(
            "AWS_EXECUTION_ENV"
        ):
            backend = "dynamodb"
        elif os.environ.get("ACE_LOCAL_STORE", "").strip():
            backend = "file"
        elif os.environ.get("DATABASE_URL", "").strip():
            backend = "postgres"
        else:
            backend = "file"

    if backend not in _SUPPORTED_BACKENDS:
        raise ValueError(
            f"Unsupported STORAGE_BACKEND={backend!r}; "
            f"expected one of {sorted(_SUPPORTED_BACKENDS)}"
        )

    if backend == "dynamodb":
        from .dynamodb import DynamoDBStorage

        _cached = DynamoDBStorage()
    elif backend in ("postgres", "postgresql"):
        from .postgres import PostgresStorage

        _cached = PostgresStorage()
    else:
        from .file import FileStorage

        _cached = FileStorage()

    return _cached
