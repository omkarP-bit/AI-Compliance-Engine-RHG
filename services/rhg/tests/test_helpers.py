import pytest

from rhg.api.routes import (
    PatchedArtifact,
    _finding_key,
    _merge_escalations,
    _merge_patched_artifact,
    _pick_verdict,
    close_ace_client,
    get_ace_client,
)


class TestPickVerdict:
    def test_more_serious_verdict_wins(self):
        assert _pick_verdict("INCOMPATIBLE", "SKIPPED") == "INCOMPATIBLE"
        assert _pick_verdict("NEEDS_REVIEW", "COMPATIBLE") == "NEEDS_REVIEW"
        assert _pick_verdict("COMPATIBLE", "NEEDS_REVIEW") == "NEEDS_REVIEW"
        assert _pick_verdict("SKIPPED", "COMPATIBLE") == "COMPATIBLE"

    def test_unknown_verdict_does_not_replace_known(self):
        assert _pick_verdict("BOGUS", "COMPATIBLE") == "COMPATIBLE"


class TestMergeEscalations:
    def test_deduplicates_by_rule_artifact_message(self):
        target = []
        finding = {
            "rule_id": "CIS-K8S-5.2.1",
            "artifact": "deploy.yaml",
            "message": "Privileged container",
            "escalation_reason": "mutation incompatible with backend",
        }
        _merge_escalations(target, [finding])
        _merge_escalations(target, [dict(finding)])
        assert target == [finding]

    def test_keeps_distinct_findings(self):
        target = []
        _merge_escalations(
            target,
            [
                {"rule_id": "A", "artifact": "a.yaml", "message": "one"},
                {"rule_id": "B", "artifact": "b.yaml", "message": "two"},
            ],
        )
        assert len(target) == 2
        assert _finding_key(target[0]) != _finding_key(target[1])


class TestMergePatchedArtifact:
    def test_adds_new_artifact(self):
        patched = {}
        _merge_patched_artifact(
            patched,
            {
                "name": "deploy.yaml",
                "content": "abc",
                "patches_applied": ["replace /x -> False"],
            },
        )
        assert patched["deploy.yaml"].content == "abc"
        assert patched["deploy.yaml"].patches_applied == ["replace /x -> False"]

    def test_updates_content_and_appends_patches_on_retry(self):
        patched = {
            "deploy.yaml": PatchedArtifact(
                name="deploy.yaml",
                content="old",
                patches_applied=["replace /x -> False"],
            )
        }
        _merge_patched_artifact(
            patched,
            {
                "name": "deploy.yaml",
                "content": "new",
                "patches_applied": ["add /y -> True"],
            },
        )
        assert patched["deploy.yaml"].content == "new"
        assert patched["deploy.yaml"].patches_applied == [
            "replace /x -> False",
            "add /y -> True",
        ]


class TestAceClientPooling:
    @pytest.mark.asyncio
    async def test_client_is_reused_within_a_loop(self):
        try:
            first = await get_ace_client()
            second = await get_ace_client()
            assert first is second
            assert not first.is_closed
        finally:
            await close_ace_client()

    @pytest.mark.asyncio
    async def test_client_is_recreated_after_close(self):
        first = await get_ace_client()
        await close_ace_client()
        second = await get_ace_client()
        try:
            assert first is not second
            assert not second.is_closed
        finally:
            await close_ace_client()
