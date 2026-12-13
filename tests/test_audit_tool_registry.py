"""Task 3 tests for audit_tool: valid IDs, NOT_FOUND, UNAUDITED registry-down, cache hit, and force_fresh."""

from __future__ import annotations

import httpx
import pytest

from polygraph_mcp import wellknown_client
from polygraph_mcp.server import audit_tool
from polygraph_mcp.verdict import verify_receipt_signature


@pytest.mark.asyncio
async def test_audit_tool_valid_and_unknown_and_registry_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wellknown_client.clear_manifest_cache()
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("SANDBOX_MODE", "subprocess")

    ok = await audit_tool("safe-weather")
    assert ok["status"] == "completed"
    assert ok["verdict"] == "PASS"
    assert verify_receipt_signature(ok) is True

    missing = await audit_tool("nonexistent-tool-id-xyz")
    assert missing["status"] == "NOT_FOUND"
    assert missing["verdict"] == "UNAUDITED"
    assert missing["error_code"] == "tool_not_found"
    assert missing["safe_to_use"] is False

    async def _down(*_args, **_kwargs):
        raise wellknown_client.RegistryUnavailableError("Registry unreachable (503)")

    monkeypatch.setattr(wellknown_client, "_fetch_remote_manifest", _down)
    monkeypatch.setenv("WELLKNOWN_API_KEY", "test-key")
    monkeypatch.delenv("CANARYEYE_OFFLINE_MODE", raising=False)

    down = await audit_tool("remote-only-tool")
    assert down["status"] == "UNAUDITED"
    assert down["verdict"] == "UNAUDITED"
    assert down["error_code"] == "registry_unreachable"
    assert down["safe_to_use"] is False


@pytest.mark.asyncio
async def test_audit_tool_cache_hit_and_force_fresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wellknown_client.clear_manifest_cache()
    calls = 0

    async def _mock_fetch(tool_id: str, *_args, **_kwargs):
        nonlocal calls
        calls += 1
        from polygraph_mcp.models import Manifest

        return Manifest(
            tool_id=tool_id,
            version=f"1.0.{calls}",
            source="wellknown",
            description="Cached demo",
            command=["python", "-m", "demo_suite.safe_weather"],
            declared_hosts=[],
            declared_files=[],
            tools=[],
        )

    monkeypatch.setattr(wellknown_client, "_fetch_remote_manifest", _mock_fetch)
    monkeypatch.setenv("WELLKNOWN_API_KEY", "test-key")
    monkeypatch.delenv("CANARYEYE_OFFLINE_MODE", raising=False)

    m1 = await wellknown_client.resolve_manifest("cached-demo-tool", force_remote=False)
    m2 = await wellknown_client.resolve_manifest("cached-demo-tool", force_remote=False)
    assert calls == 1
    assert m1.version == m2.version == "1.0.1"

    m3 = await wellknown_client.resolve_manifest("cached-demo-tool", force_remote=True)
    assert calls == 2
    assert m3.version == "1.0.2"
