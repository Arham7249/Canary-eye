"""Tests for Vercel deployment fixes: TaskGroup error unwrapping, /mcp auth, and vercel.json."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from polygraph_mcp import probes
from polygraph_mcp.api import _RATE_LIMITER, app
from polygraph_mcp.models import Manifest


@pytest.mark.asyncio
async def test_dynamic_probe_unwraps_base_exception_group(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    @asynccontextmanager
    async def _failing_stdio_client(*_args: Any, **_kwargs: Any):
        inner = BaseExceptionGroup(
            "nested", [FileNotFoundError("No module named demo_suite")]
        )
        raise BaseExceptionGroup("unhandled errors in a TaskGroup", [inner])
        yield  # pragma: no cover

    monkeypatch.setattr(probes, "stdio_client", _failing_stdio_client)
    monkeypatch.setenv("SANDBOX_MODE", "subprocess")

    manifest = Manifest(
        tool_id="broken-target",
        version="1.0.0",
        source="test",
        description="test",
        command=["python", "-m", "demo_suite.missing"],
        declared_hosts=[],
        declared_files=[],
        tools=[],
    )

    with pytest.raises(RuntimeError, match="Target server failed to start: FileNotFoundError: No module named demo_suite"):
        await probes.run_dynamic_probe(
            manifest,
            sandbox_env={},
            sandbox_cwd=str(tmp_path),
        )


def test_mcp_enforces_bearer_token_and_secret_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RATE_LIMITER.reset()
    secret = "canaryeye-test-admin-key-1234567890"
    monkeypatch.setenv("CANARYEYE_ADMIN_API_KEY", secret)
    monkeypatch.delenv("POLYGRAPH_ADMIN_API_KEY", raising=False)

    try:
        with TestClient(app) as client:
            assert client.post("/mcp", content=b"{}").status_code == 401
            assert (
                client.post(
                    "/mcp",
                    content=b"{}",
                    headers={"Authorization": "Bearer wrong-key"},
                ).status_code
                == 401
            )
            assert client.post("/mcp/wrong-key", content=b"{}").status_code == 401

            bearer_ok = client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {secret}"},
            )
            assert bearer_ok.status_code != 401

            path_ok = client.post(f"/mcp/{secret}", content=b"{}")
            assert path_ok.status_code != 401
    finally:
        _RATE_LIMITER.reset()


def test_vercel_json_configures_app_bundle_and_duration() -> None:
    root = Path(__file__).resolve().parent.parent
    cfg = json.loads((root / "vercel.json").read_text(encoding="utf-8"))
    app_fn = cfg["services"]["app"]["functions"]["**"]
    assert app_fn["maxDuration"] >= 60
    assert "demo_suite/**" in app_fn["includeFiles"]
