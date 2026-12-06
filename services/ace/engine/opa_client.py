import json
import os
import time
from typing import Any

import httpx

OPA_V1_SET_KEYS = {"allow", "deny", "patch"}


def _unwrap_set(data: dict) -> list:
    if isinstance(data, dict) and all(isinstance(k, str) for k in data):
        items = []
        for k in data:
            try:
                items.append(json.loads(k))
            except (json.JSONDecodeError, TypeError):
                items.append(k)
        return items
    return data if isinstance(data, list) else []


class OPAClient:
    def __init__(self, opa_url: str = "http://localhost:8181", health_ttl: float | None = None):
        self.base = opa_url
        self._client = httpx.AsyncClient(timeout=10.0)
        # Health is probed by every scan. Cache the result briefly so a burst of
        # releases does not pay an extra OPA round trip per request while still
        # recovering quickly when OPA comes back.
        self._health_ttl = float(
            health_ttl if health_ttl is not None else os.environ.get("OPA_HEALTH_TTL_SECONDS", "5")
        )
        self._health_cached: bool | None = None
        self._health_checked_at = 0.0

    async def evaluate(self, policy_path: str, input_data: dict) -> dict[str, Any]:
        url = f"{self.base}/v1/data/{policy_path.replace('.', '/')}"
        resp = await self._client.post(url, json={"input": input_data})
        resp.raise_for_status()
        return resp.json().get("result", {})

    async def evaluate_deny(self, policy_path: str, input_data: dict) -> list[dict]:
        result = await self.evaluate(policy_path, input_data)
        raw = result.get("deny", [])
        return _unwrap_set(raw) if isinstance(raw, dict) else raw

    async def evaluate_patch(self, policy_path: str, input_data: dict) -> list[dict]:
        result = await self.evaluate(policy_path, input_data)
        raw = result.get("patch", [])
        return _unwrap_set(raw) if isinstance(raw, dict) else raw

    async def health(self) -> bool:
        now = time.monotonic()
        if self._health_cached is not None and now - self._health_checked_at < self._health_ttl:
            return self._health_cached

        try:
            r = await self._client.get(f"{self.base}/health")
            healthy = r.status_code == 200
        except (httpx.RequestError, httpx.HTTPStatusError):
            healthy = False

        self._health_cached = healthy
        self._health_checked_at = now
        return healthy

    def invalidate_health(self) -> None:
        """Force the next :meth:`health` call to probe OPA again."""
        self._health_cached = None
        self._health_checked_at = 0.0

    async def aclose(self) -> None:
        await self._client.aclose()
