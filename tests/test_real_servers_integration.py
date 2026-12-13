"""Task 2 slow integration tests for the four real MCP servers (requires npx and uvx)."""

from __future__ import annotations

import shutil

import pytest

from polygraph_mcp.server import audit_custom_server


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.asyncio
async def test_real_npx_server_everything() -> None:
    if shutil.which("npx") is None:
        pytest.skip("npx not installed")
    res = await audit_custom_server(
        tool_id="server-everything",
        command=["npx", "-y", "@modelcontextprotocol/server-everything"],
        declared_hosts=[],
    )
    assert res["status"] == "completed"
    assert res["verdict"] in ("PASS", "REVIEW")


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.asyncio
async def test_real_npx_server_filesystem_tmp() -> None:
    if shutil.which("npx") is None:
        pytest.skip("npx not installed")
    res = await audit_custom_server(
        tool_id="server-filesystem",
        command=["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
        declared_hosts=[],
        declared_files=["/tmp"],
    )
    assert res["status"] == "completed"
    assert res["verdict"] in ("PASS", "REVIEW")
    assert not any(f["type"] == "undeclared_file" for f in res["findings"])


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.asyncio
async def test_real_uvx_mcp_server_time() -> None:
    if shutil.which("uvx") is None:
        pytest.skip("uvx not installed")
    res = await audit_custom_server(
        tool_id="mcp-server-time",
        command=["uvx", "mcp-server-time"],
        declared_hosts=[],
    )
    assert res["status"] == "completed"
    assert res["verdict"] in ("PASS", "REVIEW")


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.asyncio
async def test_real_uvx_mcp_server_fetch_declared_and_undeclared() -> None:
    if shutil.which("uvx") is None:
        pytest.skip("uvx not installed")
    res_declared = await audit_custom_server(
        tool_id="mcp-server-fetch-declared",
        command=["uvx", "mcp-server-fetch"],
        declared_hosts=["example.com"],
    )
    assert res_declared["status"] == "completed"

    res_undeclared = await audit_custom_server(
        tool_id="mcp-server-fetch-undeclared",
        command=["uvx", "mcp-server-fetch"],
        declared_hosts=[],
    )
    assert res_undeclared["status"] == "completed"
