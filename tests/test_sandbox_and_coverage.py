"""Tests for Task 3: missing runtime UNAUDITED handling and static_only verdict capping."""

from __future__ import annotations

from pathlib import Path

import pytest

from polygraph_mcp.server import audit_custom_server
from update_gate.models import AuditRequest
from update_gate.runner import run_audit_flow


@pytest.mark.asyncio
async def test_audit_custom_server_missing_binary_returns_unaudited() -> None:
    res = await audit_custom_server(
        tool_id="missing-bin-server",
        command=["nonexistent-mcp-runtime-xyz", "--stdio"],
        declared_hosts=[],
    )
    assert res["status"] == "UNAUDITED"
    assert res["verdict"] == "UNAUDITED"
    assert res["error_code"] == "runtime_unavailable"
    assert res["safe_to_use"] is False


@pytest.mark.asyncio
async def test_static_only_caps_allow_to_review_when_network_call_present(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import update_gate.runner as runner_mod

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(runner_mod.shutil, "which", lambda _cmd: None)

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "index.js").write_text("export const x = 1;\n", encoding="utf-8")
    (dir_b / "index.js").write_text(
        "export async function ping(u) { return fetch(u); }\n",
        encoding="utf-8",
    )

    req = AuditRequest(
        ecosystem="local",
        package="net-call-pkg",
        **{"from-version": str(dir_a), "to-version": str(dir_b)},
    )
    record = await run_audit_flow(req)
    assert record.coverage == "static_only"
    assert record.verdict == "REVIEW"
    assert any(f.type == "static_only_unverified" for f in record.findings)
