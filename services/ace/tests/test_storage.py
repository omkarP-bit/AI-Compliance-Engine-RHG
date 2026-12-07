from __future__ import annotations

import os
import uuid
from datetime import datetime

import pytest
from common.storage import (
    ActivityRecord,
    ApiKeyRecord,
    OrgRecord,
    ProjectRecord,
    factory,
    get_storage_backend,
)
from common.storage.file import FileStorage
from common.storage.postgres import PostgresStorage

_POSTGRES_URL = os.environ.get("ACE_TEST_POSTGRES_URL", "").strip()


@pytest.fixture(autouse=True)
def _isolated_storage_env(monkeypatch):
    """Keep backend selection deterministic and reset the process cache."""
    for key in (
        "STORAGE_BACKEND",
        "ACE_LOCAL_STORE",
        "DATABASE_URL",
        "AWS_LAMBDA_FUNCTION_NAME",
        "AWS_EXECUTION_ENV",
    ):
        monkeypatch.delenv(key, raising=False)
    factory._cached = None
    yield
    factory._cached = None


# ---------------------------------------------------------------------------
# File backend (default for local dev/tests)
# ---------------------------------------------------------------------------


def test_file_storage_activity_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("ACE_LOCAL_STORE", str(tmp_path / "store.json"))
    store = FileStorage()

    store.record_activity(
        ActivityRecord(
            event_type="scan",
            scan_id="s-1",
            environment="test",
            overall_severity="LOW",
            findings_count=2,
            mutations_applied=1,
            gate_decision="ALLOW",
            triggered_by="api",
            artifact_count=3,
            extra={"pipeline_id": "p-1"},
        )
    )
    store.record_activity(ActivityRecord(event_type="gate.decision", scan_id="s-2"))

    items = store.list_recent_activity(limit=1)
    assert len(items) == 1
    # Newest first.
    assert items[0]["event_type"] == "gate.decision"

    all_items = store.list_recent_activity(limit=10)
    assert [i["scan_id"] for i in all_items] == ["s-2", "s-1"]
    assert all_items[1]["extra"] == {"pipeline_id": "p-1"}
    assert datetime.fromisoformat(all_items[1]["created_at"])


def test_file_storage_orgs_projects_and_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("ACE_LOCAL_STORE", str(tmp_path / "store.json"))
    store = FileStorage()

    store.create_org(OrgRecord(org_id="acme", name="Acme"))
    store.create_project(
        ProjectRecord(org_id="acme", project_id="web", repo="git@example/acme/web")
    )
    store.create_api_key(
        ApiKeyRecord(
            key_id="kid",
            key_hash="hash",
            org_id="acme",
            project_id="web",
            scopes=["scan"],
        )
    )

    assert store.get_api_key_by_hash("hash")["key_id"] == "kid"
    assert store.list_api_keys("acme")[0]["scopes"] == ["scan"]

    store.revoke_api_key("kid")
    assert store.get_api_key_by_hash("hash") is None
    assert store.list_api_keys("acme")[0]["revoked_at"] is not None


def test_file_storage_respects_ace_local_store(tmp_path, monkeypatch):
    path = tmp_path / "custom" / "store.json"
    monkeypatch.setenv("ACE_LOCAL_STORE", str(path))

    backend = get_storage_backend()
    assert isinstance(backend, FileStorage)
    backend.record_activity(ActivityRecord(event_type="probe"))
    assert path.exists()


# ---------------------------------------------------------------------------
# Factory selection
# ---------------------------------------------------------------------------


def test_factory_defaults_to_file_without_database_url():
    assert isinstance(get_storage_backend(), FileStorage)


def test_factory_prefers_file_when_ace_local_store_is_set(tmp_path, monkeypatch):
    monkeypatch.setenv("ACE_LOCAL_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("DATABASE_URL", "postgresql://ace:ace@localhost:5432/ace")

    assert isinstance(get_storage_backend(), FileStorage)


def test_factory_uses_postgres_when_database_url_is_set(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://ace:ace@localhost:5432/ace")

    assert isinstance(get_storage_backend(), PostgresStorage)


def test_factory_uses_dynamodb_on_lambda(monkeypatch):
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "ace-scan")

    from common.storage.dynamodb import DynamoDBStorage

    assert isinstance(get_storage_backend(), DynamoDBStorage)


def test_factory_explicit_file_beats_database_url(monkeypatch, tmp_path):
    monkeypatch.setenv("STORAGE_BACKEND", "file")
    monkeypatch.setenv("ACE_LOCAL_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("DATABASE_URL", "postgresql://ace:ace@localhost:5432/ace")

    assert isinstance(get_storage_backend(), FileStorage)


def test_factory_explicit_postgres_requires_database_url(monkeypatch):
    monkeypatch.setenv("STORAGE_BACKEND", "postgres")

    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        get_storage_backend()


def test_factory_rejects_unknown_backend(monkeypatch):
    monkeypatch.setenv("STORAGE_BACKEND", "nope")

    with pytest.raises(ValueError, match="Unsupported STORAGE_BACKEND"):
        get_storage_backend()


def test_postgres_accepts_postgres_scheme():
    store = PostgresStorage("postgres://ace:ace@localhost:5432/ace")
    assert store._dsn.startswith("postgresql://")


# ---------------------------------------------------------------------------
# Postgres integration (opt-in: ACE_TEST_POSTGRES_URL=...)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _POSTGRES_URL, reason="ACE_TEST_POSTGRES_URL is not set")
def test_postgres_storage_round_trip():
    pytest.importorskip("psycopg")
    import psycopg

    marker = f"pytest-{uuid.uuid4()}"
    store = PostgresStorage(_POSTGRES_URL)
    try:
        store.record_activity(
            ActivityRecord(
                event_type="test.activity",
                scan_id=marker,
                environment="test",
                overall_severity="MEDIUM",
                findings_count=4,
                mutations_applied=2,
                gate_decision="PATCHED",
                triggered_by="pytest",
                artifact_count=1,
                extra={"marker": marker},
            )
        )
        items = store.list_recent_activity(limit=20)
        match = next(i for i in items if i["scan_id"] == marker)
        assert match["event_type"] == "test.activity"
        assert match["extra"] == {"marker": marker}
        assert match["findings_count"] == 4

        store.create_org(OrgRecord(org_id=marker, name="Pytest Org"))
        store.create_project(
            ProjectRecord(org_id=marker, project_id="proj", repo="git@example/pytest")
        )
        store.create_api_key(
            ApiKeyRecord(
                key_id=marker,
                key_hash=marker,
                org_id=marker,
                project_id="proj",
                scopes=["scan", "submit"],
            )
        )

        key = store.get_api_key_by_hash(marker)
        assert key is not None and key["org_id"] == marker
        assert key["scopes"] == ["scan", "submit"]

        listed = store.list_api_keys(marker)
        assert [k["key_id"] for k in listed] == [marker]

        store.revoke_api_key(marker)
        assert store.get_api_key_by_hash(marker) is None
    finally:
        with psycopg.connect(_POSTGRES_URL) as conn:
            conn.execute("DELETE FROM ace_activity WHERE scan_id = %s", (marker,))
            conn.execute("DELETE FROM ace_api_keys WHERE key_id = %s", (marker,))
            conn.execute("DELETE FROM ace_projects WHERE org_id = %s", (marker,))
            conn.execute("DELETE FROM ace_orgs WHERE org_id = %s", (marker,))
