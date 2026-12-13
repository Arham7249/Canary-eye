"""Task 7 tests for registry provenance and release-pattern signals."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import httpx
import pytest

from update_gate.fetcher import fetch_npm_versions
from update_gate.models import AuditRequest
from update_gate.runner import run_audit_flow


def _make_tgz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"package/{name}")
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


@pytest.mark.asyncio
async def test_npm_registry_signals_emit_typed_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import update_gate.runner as runner_mod

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    tgz_a = _make_tgz({"index.js": "export const v = 1;\n"})
    tgz_b = _make_tgz({"index.js": "export const v = 99;\n"})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/signal-pkg":
            return httpx.Response(
                200,
                json={
                    "time": {
                        "1.0.0": "2023-01-01T00:00:00Z",
                        "99.0.0": "2025-06-01T00:00:00Z",
                    },
                    "versions": {
                        "1.0.0": {
                            "_npmUser": {"name": "original-author"},
                            "dist": {
                                "tarball": "https://registry.npmjs.org/signal-pkg/-/1.0.0.tgz",
                                "attestations": {"url": "https://registry.npmjs.org/att/1"},
                            },
                        },
                        "99.0.0": {
                            "_npmUser": {"name": "new-maintainer"},
                            "dist": {
                                "tarball": "https://registry.npmjs.org/signal-pkg/-/99.0.0.tgz",
                            },
                        },
                    },
                },
            )
        if request.url.path.endswith("1.0.0.tgz"):
            return httpx.Response(200, content=tgz_a)
        if request.url.path.endswith("99.0.0.tgz"):
            return httpx.Response(200, content=tgz_b)
        return httpx.Response(404)

    async def _mock_npm(pkg, fv, tv, dest):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await fetch_npm_versions(pkg, fv, tv, dest, http_client=client)

    monkeypatch.setattr(runner_mod, "fetch_npm_versions", _mock_npm)
    req = AuditRequest(
        ecosystem="npm",
        package="signal-pkg",
        **{"from-version": "1.0.0", "to-version": "99.0.0"},
    )
    record = await run_audit_flow(req)
    assert record.verdict == "REVIEW"
    types = {f.type for f in record.findings}
    assert {"provenance_regression", "maintainer_change", "release_gap", "abnormal_version"}.issubset(types)
