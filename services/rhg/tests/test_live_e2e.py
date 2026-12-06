"""Live end-to-end test across OPA, ACE and RHG.

Unlike ``test_agentic_e2e.py`` (ASGI in-process, OPA and LLM stubbed), this
suite boots the real services as subprocesses:

    opa run --server           (real Rego policies from policies/)
    uvicorn ace.main:app       (real scanner, PatchEngine, LangGraph loop)
    uvicorn rhg.main:app       (real gate, batch ACE client)

The only fake is the LLM endpoint: an in-process OpenAI-compatible server that
answers context and verification prompts deterministically and refuses to
remediate (OPA owns every patch). That makes the agentic path reproducible
without a Nebius key while still running every line of service code.

The release under test is the repo-owned fixture in ``samples/e2e-app``:
patchable Kubernetes and Terraform artifacts plus a non-patchable Dockerfile
and a backend profile. It is opt-in so the normal unit suite stays fast:

    ACE_E2E=1 python -m pytest services/rhg/tests/test_live_e2e.py -v

CI runs it in the dedicated ``e2e`` job (which installs the OPA binary).
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLES = REPO_ROOT / "samples" / "e2e-app"
POLICIES = REPO_ROOT / "policies"
OPA_BIN = os.environ.get("OPA_BIN", "opa")

ENABLED = os.environ.get("ACE_E2E", "").strip() == "1"

pytestmark = pytest.mark.skipif(
    not ENABLED,
    reason="live services are opt-in; set ACE_E2E=1 to run",
)

# Rules the fixture deliberately triggers, grouped by the artifact that owns
# them. Used both to prove the scan found them and to prove the patched release
# clears every patchable one.
K8S_RULES = {
    "CIS-K8S-5.2.1",
    "CIS-K8S-5.2.2",
    "CIS-K8S-5.2.5",
    "CIS-K8S-5.4.1",
    "CIS-K8S-5.4.2",
}
TERRAFORM_RULES = {"CIS-TERRAFORM-1", "CIS-TERRAFORM-2"}
DOCKER_RULES = {"CIS-DL-1.1", "CIS-DL-2.2"}
PATCHABLE_RULES = K8S_RULES | TERRAFORM_RULES


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _read(path: Path) -> bytes:
    return path.read_bytes()


def _artifacts() -> list[dict]:
    return [
        {
            "type": "kubernetes",
            "name": "deployment.yaml",
            "content": _b64(_read(SAMPLES / "k8s" / "deployment.yaml")),
        },
        {
            "type": "terraform",
            "name": "main.tf",
            "content": _b64(_read(SAMPLES / "terraform" / "main.tf")),
        },
        {
            "type": "dockerfile",
            "name": "Dockerfile",
            "content": _b64(_read(SAMPLES / "Dockerfile")),
        },
    ]


def _backend_source() -> list[dict]:
    return [
        {
            "language": "python",
            "filename": "main.py",
            "content": _b64(_read(SAMPLES / "backend" / "main.py")),
        }
    ]


def _release_payload(pipeline_id: str) -> dict:
    return {
        "pipeline_id": pipeline_id,
        "repo": "ace-rhg/e2e-app",
        "branch": "main",
        "environment": "production",
        "artifacts": _artifacts(),
        "backend_source": _backend_source(),
    }


def _scan_payload(pipeline_id: str, artifacts: list[dict] | None = None) -> dict:
    return {
        "pipeline_id": pipeline_id,
        "environment": "production",
        "artifacts": artifacts or _artifacts(),
        "backend_source": _backend_source(),
    }


def _fake_llm_reply(prompt: str) -> str:
    """Answer each agent prompt with the JSON shape it expects.

    Remediation prompts are answered with ESCALATE: if the policy-first planner
    ever falls back to the model for a patchable finding, the gate should block
    instead of the test silently accepting a model-authored patch.
    """
    if "Answer these questions in JSON" in prompt:
        return json.dumps(
            {
                "what_is_deployed": "The e2e-api Deployment in production.",
                "why_violation_matters": "The finding weakens pod isolation.",
                "affected_components": ["e2e-api"],
                "context_risk_note": "Deterministic fixture used by the live e2e test.",
            }
        )
    if "Determine next action. Return JSON" in prompt:
        return json.dumps(
            {
                "verdict": "PASS",
                "next_action": "GATE",
                "diagnosis": "OPA re-scan cleared the finding.",
                "retry_safe": False,
                "escalation_reason": "",
            }
        )
    return json.dumps(
        {
            "action": "ESCALATE",
            "reason": "Live e2e test refuses LLM-authored patches; OPA must own remediation.",
            "confidence": 0.0,
            "requires_human_review": True,
            "proposed_patches": [],
            "safety_notes": "",
        }
    )


class _FakeLLMHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        prompt = "\n".join(
            str(message.get("content", "")) for message in body.get("messages", [])
        )
        content = _fake_llm_reply(prompt)
        payload = json.dumps(
            {
                "id": "chatcmpl-live-e2e",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: object) -> None:
        """Silence per-request logging from the fake server."""


def _tail(path: Path, limit: int = 40) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return "<no log>"
    return "\n".join(lines[-limit:])


def _wait_for_http(
    url: str,
    proc: subprocess.Popen,
    log_path: Path,
    *,
    timeout: float = 45.0,
) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"service exited with {proc.returncode} before {url} was ready\n"
                f"--- {log_path} ---\n{_tail(log_path)}"
            )
        try:
            response = httpx.get(url, timeout=2.0)
            if response.status_code == 200:
                return
        except Exception as exc:  # noqa: BLE001 - keep polling until the deadline
            last_error = exc
        time.sleep(0.25)
    raise RuntimeError(
        f"timed out waiting for {url}: {last_error}\n"
        f"--- {log_path} ---\n{_tail(log_path)}"
    )


def _terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)


@pytest.fixture(scope="module")
def live_stack(tmp_path_factory):
    if shutil.which(OPA_BIN) is None:
        pytest.skip(f"OPA binary {OPA_BIN!r} is not on PATH")

    tmp = tmp_path_factory.mktemp("ace-live-e2e")
    ace_log = tmp / "ace.log"
    rhg_log = tmp / "rhg.log"
    opa_log = tmp / "opa.log"

    opa_port = _free_port()
    ace_port = _free_port()
    rhg_port = _free_port()
    llm_port = _free_port()

    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT), str(REPO_ROOT / "services"), str(REPO_ROOT / "cli")]
    )
    env["ACE_METRICS_ENABLED"] = "false"
    env["RHG_METRICS_ENABLED"] = "false"
    env["ACE_COMPAT_AGENT"] = "false"
    env["ACE_LOCAL_STORE"] = str(tmp / "local_store.json")
    env["OPA_URL"] = f"http://127.0.0.1:{opa_port}"
    env["ACE_URL"] = f"http://127.0.0.1:{ace_port}"
    env["MODEL_PROVIDER"] = "nebius"
    env["NEBIUS_BASE_URL"] = f"http://127.0.0.1:{llm_port}/v1"
    env["NEBIUS_API_KEY"] = "live-e2e-key"

    llm_server = ThreadingHTTPServer(("127.0.0.1", llm_port), _FakeLLMHandler)
    llm_thread = threading.Thread(target=llm_server.serve_forever, daemon=True)
    llm_thread.start()

    opa_proc = subprocess.Popen(
        [OPA_BIN, "run", "--server", f"--addr=127.0.0.1:{opa_port}", str(POLICIES)],
        cwd=REPO_ROOT,
        env=env,
        stdout=opa_log.open("w"),
        stderr=subprocess.STDOUT,
    )
    ace_proc: subprocess.Popen | None = None
    rhg_proc: subprocess.Popen | None = None
    try:
        _wait_for_http(
            f"http://127.0.0.1:{opa_port}/health", opa_proc, opa_log
        )
        ace_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "ace.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(ace_port),
                "--log-level",
                "warning",
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=ace_log.open("w"),
            stderr=subprocess.STDOUT,
        )
        _wait_for_http(
            f"http://127.0.0.1:{ace_port}/health", ace_proc, ace_log
        )
        rhg_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "rhg.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(rhg_port),
                "--log-level",
                "warning",
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=rhg_log.open("w"),
            stderr=subprocess.STDOUT,
        )
        _wait_for_http(
            f"http://127.0.0.1:{rhg_port}/health", rhg_proc, rhg_log
        )

        yield {
            "ace": f"http://127.0.0.1:{ace_port}",
            "rhg": f"http://127.0.0.1:{rhg_port}",
            "logs": {"ace": ace_log, "rhg": rhg_log, "opa": opa_log},
        }
    finally:
        for proc in (rhg_proc, ace_proc, opa_proc):
            if proc is not None:
                _terminate(proc)
        llm_server.shutdown()
        llm_server.server_close()


def _post(base: str, path: str, payload: dict, logs: dict) -> dict:
    try:
        with httpx.Client(timeout=120.0) as client:
            response = client.post(f"{base}{path}", json=payload)
    except httpx.HTTPError as exc:
        raise AssertionError(
            f"POST {path} failed: {exc}\n--- ace log ---\n{_tail(logs['ace'])}"
            f"\n--- rhg log ---\n{_tail(logs['rhg'])}"
        ) from exc
    if response.status_code != 200:
        raise AssertionError(
            f"POST {path} -> {response.status_code}: {response.text[:2000]}\n"
            f"--- ace log ---\n{_tail(logs['ace'])}\n"
            f"--- rhg log ---\n{_tail(logs['rhg'])}"
        )
    return response.json()


def test_scan_finds_every_fixture_rule(live_stack):
    scan = _post(
        live_stack["ace"],
        "/ace/scan",
        _scan_payload("e2e-scan"),
        live_stack["logs"],
    )

    rules = {finding["rule_id"] for finding in scan["findings"]}
    assert K8S_RULES | TERRAFORM_RULES | DOCKER_RULES <= rules
    assert scan["overall_severity"] == "CRITICAL"
    assert scan["risk_score"] > 0

    for finding in scan["findings"]:
        if finding["rule_id"] in PATCHABLE_RULES:
            assert finding["patchable"] is True, finding
        if finding["rule_id"] in DOCKER_RULES:
            assert finding["patchable"] is False, finding

    profile = scan["backend_scan"]
    assert profile["language"] == "python"
    assert profile["port_bindings"] == [8080]
    assert profile["env_vars_used"] == ["DATABASE_URL"]
    assert profile["frameworks"] == ["fastapi"]
    assert profile["routes"] == ["/healthz"]


def test_rhg_submit_patches_the_release_and_passes_the_gate(live_stack):
    result = _post(
        live_stack["rhg"],
        "/rhg/submit",
        _release_payload("e2e-rhg-submit"),
        live_stack["logs"],
    )

    assert result["decision"] == "PATCHED"
    assert result["blocking_findings"] == []
    assert result["mutations_applied"] >= 8
    assert result["compatibility_verdict"] == "COMPATIBLE"
    assert {plan["name"] for plan in result["patched_artifacts"]} == {
        "deployment.yaml",
        "main.tf",
    }

    # Re-scan the patched bodies independently: every patchable fixture rule
    # must be gone, and only the non-patchable Dockerfile findings may remain.
    patched = {
        plan["name"]: plan["content"] for plan in result["patched_artifacts"]
    }
    rescan_artifacts = [
        {**artifact, "content": patched.get(artifact["name"], artifact["content"])}
        for artifact in _artifacts()
    ]
    rescan = _post(
        live_stack["ace"],
        "/ace/scan",
        _scan_payload("e2e-rhg-rescan", rescan_artifacts),
        live_stack["logs"],
    )
    rescan_rules = {finding["rule_id"] for finding in rescan["findings"]}
    assert not (rescan_rules & PATCHABLE_RULES), rescan_rules
    assert rescan_rules == DOCKER_RULES
    assert rescan["overall_severity"] == "MEDIUM"


def test_ace_agent_uses_policy_patches_and_does_not_block(live_stack):
    result = _post(
        live_stack["ace"],
        "/ace/agent",
        _release_payload("e2e-agent"),
        live_stack["logs"],
    )

    assert result["decision"] == "PATCHED"
    assert result["blocked_findings"] == []
    assert result["mutations_applied"] >= 8
    assert result["compatibility_verdict"] == "COMPATIBLE"
    assert result["escalated"] is False
    assert {plan["name"] for plan in result["patched_artifacts"]} == {
        "deployment.yaml",
        "main.tf",
    }

    # One OPA patch pass clears several findings. The graph must record the
    # later ones as resolved-as-already-cleared, never as HIGH blocks.
    resolved = result["resolved_findings"]
    assert any(entry.get("already_cleared") for entry in resolved)
    assert any(entry.get("skipped") for entry in resolved)

    # No patch can be model-authored: the fake LLM only ever escalates
    # remediation prompts, so a patched release proves OPA authored the plan.
    remediation_steps = [
        entry
        for entry in result["audit_trail"]
        if entry.get("step") == "remediation_planned"
        and entry.get("action") == "PATCH"
    ]
    assert remediation_steps
    assert all(entry.get("source") == "opa" for entry in remediation_steps)
