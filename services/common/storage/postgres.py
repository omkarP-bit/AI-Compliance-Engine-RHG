from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .base import ActivityRecord, ApiKeyRecord, OrgRecord, ProjectRecord, StorageBackend

# Idempotent DDL. Executed one statement at a time because psycopg's extended
# query protocol does not allow multiple statements in a single execute().
_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS ace_activity (
        id BIGSERIAL PRIMARY KEY,
        event_type TEXT NOT NULL,
        scan_id TEXT,
        repo TEXT,
        branch TEXT,
        environment TEXT,
        overall_severity TEXT,
        findings_count INTEGER NOT NULL DEFAULT 0,
        mutations_applied INTEGER NOT NULL DEFAULT 0,
        gate_decision TEXT,
        triggered_by TEXT,
        artifact_count INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        extra JSONB NOT NULL DEFAULT '{}'::jsonb
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ace_activity_created_at_idx
        ON ace_activity (created_at DESC, id DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS ace_orgs (
        org_id TEXT PRIMARY KEY,
        name TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ace_projects (
        org_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        repo TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (org_id, project_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ace_api_keys (
        key_id TEXT PRIMARY KEY,
        key_hash TEXT NOT NULL UNIQUE,
        org_id TEXT NOT NULL,
        project_id TEXT,
        repo_pattern TEXT,
        scopes JSONB NOT NULL DEFAULT '["scan", "submit"]'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        expires_at TIMESTAMPTZ,
        revoked_at TIMESTAMPTZ
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ace_api_keys_hash_idx
        ON ace_api_keys (key_hash) WHERE revoked_at IS NULL
    """,
)


def _iso(value: datetime | None) -> str | None:
    """Render a DB timestamp the same way the file backend does (naive UTC)."""
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat()


def _api_key_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "key_id": row["key_id"],
        "key_hash": row["key_hash"],
        "org_id": row["org_id"],
        "project_id": row.get("project_id"),
        "repo_pattern": row.get("repo_pattern"),
        "scopes": row.get("scopes") or ["scan", "submit"],
        "created_at": _iso(row.get("created_at")),
        "expires_at": _iso(row.get("expires_at")),
        "revoked_at": _iso(row.get("revoked_at")),
    }


class PostgresStorage(StorageBackend):
    """PostgreSQL-backed storage for activity, orgs, projects and API keys.

    The connection string comes from ``DATABASE_URL``. Connections are opened
    per operation (rather than shared) so the backend is safe to call from the
    thread pool FastAPI uses for sync endpoints. The schema is created lazily,
    once per process, with idempotent DDL.
    """

    def __init__(self, database_url: str | None = None) -> None:
        dsn = (database_url or os.environ.get("DATABASE_URL", "")).strip()
        if not dsn:
            raise RuntimeError(
                "The postgres storage backend requires DATABASE_URL "
                "(e.g. postgresql://ace:ace@database:5432/ace)"
            )
        if dsn.startswith("postgres://"):
            # libpq only understands the postgresql:// URI scheme.
            dsn = "postgresql://" + dsn[len("postgres://") :]
        self._dsn = dsn
        self._schema_ready = False
        self._schema_lock = threading.Lock()

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:  # pragma: no cover - depends on install layout
            raise RuntimeError(
                "psycopg is required for the postgres storage backend; "
                "install 'psycopg[binary]' (see services/ace/requirements.txt)"
            ) from exc

        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            yield conn

    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        with self._schema_lock:
            if self._schema_ready:
                return
            with self._connect() as conn:
                for statement in _SCHEMA_STATEMENTS:
                    conn.execute(statement)
            self._schema_ready = True

    def record_activity(self, record: ActivityRecord) -> None:
        self._ensure_schema()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ace_activity (
                    event_type, scan_id, repo, branch, environment,
                    overall_severity, findings_count, mutations_applied,
                    gate_decision, triggered_by, artifact_count, created_at, extra
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s, COALESCE(%s::timestamptz, now()), %s::jsonb
                )
                """,
                (
                    record.event_type,
                    record.scan_id,
                    record.repo,
                    record.branch,
                    record.environment,
                    record.overall_severity,
                    record.findings_count,
                    record.mutations_applied,
                    record.gate_decision,
                    record.triggered_by,
                    record.artifact_count,
                    record.created_at,
                    json.dumps(record.extra or {}),
                ),
            )

    def list_recent_activity(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        self._ensure_schema()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT event_type, scan_id, repo, branch, environment,
                       overall_severity, findings_count, mutations_applied,
                       gate_decision, triggered_by, artifact_count, created_at, extra
                FROM ace_activity
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            row = dict(row)
            row["created_at"] = _iso(row.get("created_at"))
            row["extra"] = row.get("extra") or {}
            items.append(row)
        return items

    def record_scan_summary(self, summary: dict[str, Any]) -> None:
        return

    def record_gate_decision(self, decision: dict[str, Any]) -> None:
        return

    def create_org(self, org: OrgRecord) -> None:
        self._ensure_schema()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ace_orgs (org_id, name, created_at)
                VALUES (%s, %s, COALESCE(%s::timestamptz, now()))
                ON CONFLICT (org_id) DO UPDATE SET name = EXCLUDED.name
                """,
                (org.org_id, org.name, org.created_at),
            )

    def create_project(self, project: ProjectRecord) -> None:
        self._ensure_schema()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ace_projects (org_id, project_id, repo, created_at)
                VALUES (%s, %s, %s, COALESCE(%s::timestamptz, now()))
                ON CONFLICT (org_id, project_id) DO UPDATE SET repo = EXCLUDED.repo
                """,
                (project.org_id, project.project_id, project.repo, project.created_at),
            )

    def create_api_key(self, key: ApiKeyRecord) -> None:
        self._ensure_schema()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ace_api_keys (
                    key_id, key_hash, org_id, project_id, repo_pattern,
                    scopes, created_at, expires_at, revoked_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s::jsonb, COALESCE(%s::timestamptz, now()), %s::timestamptz, NULL
                )
                ON CONFLICT (key_id) DO UPDATE SET
                    key_hash = EXCLUDED.key_hash,
                    org_id = EXCLUDED.org_id,
                    project_id = EXCLUDED.project_id,
                    repo_pattern = EXCLUDED.repo_pattern,
                    scopes = EXCLUDED.scopes
                """,
                (
                    key.key_id,
                    key.key_hash,
                    key.org_id,
                    key.project_id,
                    key.repo_pattern,
                    json.dumps(key.scopes or ["scan", "submit"]),
                    key.created_at,
                    key.expires_at,
                ),
            )

    def get_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        self._ensure_schema()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT key_id, key_hash, org_id, project_id, repo_pattern,
                       scopes, created_at, expires_at, revoked_at
                FROM ace_api_keys
                WHERE key_hash = %s AND revoked_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (key_hash,),
            ).fetchone()
        return _api_key_row(dict(row)) if row else None

    def list_api_keys(self, org_id: str | None = None) -> list[dict[str, Any]]:
        self._ensure_schema()
        with self._connect() as conn:
            if org_id:
                rows = conn.execute(
                    """
                    SELECT key_id, key_hash, org_id, project_id, repo_pattern,
                           scopes, created_at, expires_at, revoked_at
                    FROM ace_api_keys
                    WHERE org_id = %s
                    ORDER BY created_at DESC
                    """,
                    (org_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT key_id, key_hash, org_id, project_id, repo_pattern,
                           scopes, created_at, expires_at, revoked_at
                    FROM ace_api_keys
                    ORDER BY created_at DESC
                    """
                ).fetchall()
        return [_api_key_row(dict(row)) for row in rows]

    def revoke_api_key(self, key_id: str) -> None:
        self._ensure_schema()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE ace_api_keys
                SET revoked_at = now()
                WHERE key_id = %s AND revoked_at IS NULL
                """,
                (key_id,),
            )
