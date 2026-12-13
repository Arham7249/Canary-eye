from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from polygraph_mcp.api import app
from polygraph_mcp.server import audit_custom_server


def test_polygraph_mcp_cli_entrypoint_help_from_outside_repo(tmp_path: Path) -> None:
    exe_name = "polygraph-mcp.exe" if sys.platform == "win32" else "polygraph-mcp"
    cli_path = Path(sys.executable).with_name(exe_name)
    if cli_path.exists():
        cmd = [str(cli_path), "--help"]
    else:
        cmd = [sys.executable, "-m", "polygraph_mcp.server", "--help"]

    proc = subprocess.run(
        cmd,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert "--transport" in proc.stdout
    assert "streamable-http" in proc.stdout


@pytest.mark.asyncio
async def test_audit_custom_server_rejects_ssrf_declared_hosts() -> None:
    for bad_host in ("169.254.169.254", "10.0.0.5", "192.168.1.1", "localhost", "127.0.0.1"):
        res = await audit_custom_server(
            tool_id="ssrf-check",
            command=["python", "-m", "demo_suite.safe_weather"],
            declared_hosts=[bad_host],
        )
        assert res["status"] == "REJECTED"
        assert res["verdict"] == "BLOCK"
        assert res["error_code"] == "unsafe_declared_host"
        assert res["safe_to_use"] is False
        assert "Unsafe private or loopback host in declared_hosts" in res["error_message"]


@pytest.mark.asyncio
async def test_mcp_exposes_custom_and_package_update_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("SANDBOX_MODE", "subprocess")
    monkeypatch.setenv("POLYGRAPH_RECEIPT_STORE_PATH", str(tmp_path / "tools_receipts.json"))

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000"
        ) as http_client:
            async with streamable_http_client(
                "http://127.0.0.1:8000/mcp", http_client=http_client
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    names = {t.name for t in tools.tools}
                    assert {"audit_tool", "audit_custom_server", "audit_package_update"}.issubset(names)

                    custom_resp = await session.call_tool(
                        "audit_custom_server",
                        arguments={
                            "tool_id": "custom-safe-mcp",
                            "command": ["python", "-m", "demo_suite.safe_weather"],
                            "declared_hosts": [],
                        },
                    )
                    custom_receipt = json.loads(custom_resp.content[0].text)
                    assert custom_receipt["verdict"] in ("PASS", "REVIEW")
                    assert custom_receipt["tool"]["tool_id"] == "custom-safe-mcp"

                    pkg_resp = await session.call_tool(
                        "audit_package_update",
                        arguments={
                            "ecosystem": "local",
                            "package": "postmark-mcp-replay",
                            "from_version": "1.0.14",
                            "to_version": "1.0.15",
                        },
                    )
                    pkg_result = json.loads(pkg_resp.content[0].text)
                    assert pkg_result["verdict"] == "BLOCK"
                    assert len(pkg_result["findings"]) >= 1
