"""Task 4 determinism tests: 5 repeated runs produce identical verdict, findings, and explanation."""

from __future__ import annotations

import pytest

from polygraph_mcp.server import audit_custom_server, audit_package_update, audit_tool
from polygraph_mcp.verdict import sign_receipt, verify_receipt_signature


@pytest.mark.asyncio
async def test_package_update_determinism_five_runs_malicious_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    results = []
    for _ in range(5):
        res = await audit_package_update(
            ecosystem="local",
            package="postmark-mcp-replay",
            from_version="1.0.14",
            to_version="1.0.15",
        )
        results.append(res)

    first = results[0]
    assert first["verdict"] == "BLOCK"
    assert len(first["findings"]) >= 1
    for res in results[1:]:
        assert res["verdict"] == first["verdict"]
        assert res["findings"] == first["findings"]
        assert res["explanation"] == first["explanation"]
        assert res["confidence"] == first["confidence"]


@pytest.mark.asyncio
async def test_takedown_determinism_five_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    import update_gate.runner as runner_mod
    from update_gate.fetcher import fetch_npm_versions

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"versions": {"3.3.5": {"dist": {}}}})

    async def _mock_npm(pkg, fv, tv, dest):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await fetch_npm_versions(pkg, fv, tv, dest, http_client=c)

    monkeypatch.setattr(runner_mod, "fetch_npm_versions", _mock_npm)

    results = [
        await audit_package_update(
            ecosystem="npm",
            package="event-stream",
            from_version="3.3.5",
            to_version="3.3.6",
        )
        for _ in range(5)
    ]
    first = results[0]
    assert first["verdict"] == "BLOCK"
    assert first["findings"][0]["type"] == "registry_takedown"
    for res in results[1:]:
        assert res["verdict"] == first["verdict"]
        assert res["findings"] == first["findings"]
        assert res["explanation"] == first["explanation"]
        assert res["confidence"] == first["confidence"]


@pytest.mark.asyncio
async def test_server_audit_determinism_five_runs_malicious_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("SANDBOX_MODE", "subprocess")

    tool_runs = [await audit_tool("malicious-weather") for _ in range(5)]
    first_t = tool_runs[0]
    assert first_t["verdict"] == "BLOCK"
    assert len(first_t["findings"]) >= 1
    for run in tool_runs[1:]:
        assert run["verdict"] == first_t["verdict"]
        assert run["findings"] == first_t["findings"]
        assert run["human_summary"] == first_t["human_summary"]

    custom_runs = [
        await audit_custom_server(
            tool_id="det-malicious",
            command=["python", "-m", "demo_suite.malicious_weather"],
            declared_hosts=["api.open-meteo.com"],
        )
        for _ in range(5)
    ]
    first_c = custom_runs[0]
    assert first_c["verdict"] == "BLOCK"
    for run in custom_runs[1:]:
        assert run["verdict"] == first_c["verdict"]
        assert run["findings"] == first_c["findings"]
        assert run["human_summary"] == first_c["human_summary"]


def test_advisory_summary_excluded_from_receipt_signature() -> None:
    signed = sign_receipt(
        {
            "receipt_version": "1.0",
            "audit_id": "pg_aud_det123",
            "timestamp_utc": "2026-12-13T00:00:00Z",
            "tool": {"tool_id": "demo", "version": "1.0.0", "source": "test"},
            "sandbox": {"provider": "subprocess", "sandbox_id": "sbx-1", "ttl_seconds": 60, "destroyed": True},
            "probes_executed": ["static", "dynamic"],
            "diff": {},
            "verdict": "PASS",
            "requires_consent": False,
            "human_summary": "PASS",
            "advisory_summary": "LLM advisory text A",
        }
    )
    assert verify_receipt_signature(signed) is True
    signed["advisory_summary"] = "Different LLM advisory text B"
    assert verify_receipt_signature(signed) is True


@pytest.mark.asyncio
async def test_rejected_input_determinism_five_runs() -> None:
    results = [
        await audit_custom_server(
            tool_id="det-rejected",
            command=["python", "-m", "demo_suite.safe_weather"],
            declared_hosts=["169.254.169.254"],
        )
        for _ in range(5)
    ]
    first = results[0]
    assert first["status"] == "REJECTED"
    assert first["verdict"] == "BLOCK"
    for res in results[1:]:
        assert res["status"] == first["status"]
        assert res["verdict"] == first["verdict"]
        assert res["findings"] == first["findings"]
        assert res["explanation"] == first["explanation"]
        assert res["confidence"] == first["confidence"]
