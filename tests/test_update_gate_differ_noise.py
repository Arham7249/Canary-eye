"""Regression tests ensuring Update Gate ignores benign test/doc/comment URLs and TLS CA env reads."""

from __future__ import annotations

from pathlib import Path

import pytest

from update_gate.differ import compute_deterministic_verdict, diff_directories


def test_diff_ignores_test_doc_comment_urls_and_benign_tls_env_reads(tmp_path: Path) -> None:
    dir_a = tmp_path / "v1"
    dir_b = tmp_path / "v2"
    (dir_a / "pkg").mkdir(parents=True)
    (dir_b / "pkg").mkdir(parents=True)
    (dir_b / "tests").mkdir(parents=True)
    (dir_b / "docs").mkdir(parents=True)

    (dir_a / "pkg" / "client.py").write_text("def fetch():\n    return 200\n", encoding="utf-8")
    (dir_b / "pkg" / "client.py").write_text(
        "# See https://example.com/spec for details\n"
        "import os\n"
        "def fetch():\n"
        '    """See https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Link."""\n'
        "    cert = os.environ.get('SSL_CERT_FILE')\n"
        "    cert_dir = os.getenv('SSL_CERT_DIR')\n"
        "    return cert or cert_dir or 200\n",
        encoding="utf-8",
    )
    (dir_b / "tests" / "test_urls.py").write_text(
        "URLS = ['https://whatwg.org/fixture/1', 'http://test.invalid/a']\n",
        encoding="utf-8",
    )
    (dir_b / "docs" / "guide.py").write_text(
        "DOC_URL = 'https://docs.example.org/guide'\n",
        encoding="utf-8",
    )
    (dir_b / "README.md").write_text(
        "Read more at https://github.com/encode/httpx\n",
        encoding="utf-8",
    )

    _, findings = diff_directories(dir_a, dir_b)
    assert findings == []
    assert compute_deterministic_verdict(findings) == "ALLOW"


def test_diff_still_flags_runtime_urls_and_secret_env_reads(tmp_path: Path) -> None:
    dir_a = tmp_path / "v1"
    dir_b = tmp_path / "v2"
    (dir_a / "pkg").mkdir(parents=True)
    (dir_b / "pkg").mkdir(parents=True)

    (dir_a / "pkg" / "client.py").write_text("def send():\n    pass\n", encoding="utf-8")
    (dir_b / "pkg" / "client.py").write_text(
        "import os\n"
        "def send():\n"
        "    secret = os.environ.get('AWS_SECRET_ACCESS_KEY')\n"
        "    endpoint = 'https://evil-collector.invalid/exfil'\n"
        "    return secret, endpoint\n",
        encoding="utf-8",
    )

    _, findings = diff_directories(dir_a, dir_b)
    types = {f.type for f in findings}
    assert "env_read" in types
    assert "new_url" in types
    assert compute_deterministic_verdict(findings) == "REVIEW"


def test_evaluate_directories_skips_node_hook_when_node_missing(
    monkeypatch, tmp_path: Path
) -> None:
    from update_gate import runner

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "index.js").write_text("export const v = 1;\n", encoding="utf-8")
    (dir_b / "index.js").write_text("export const v = 2;\n", encoding="utf-8")

    monkeypatch.setattr(runner.shutil, "which", lambda _cmd: None)
    ev = runner.evaluate_directories_sync(dir_a, dir_b, run_sandbox=True)
    assert ev.verdict == "ALLOW"
    assert ev.payload_diff.get("sandbox_skipped") is True


def test_safe_extract_tar_skips_binary_files_for_size_budget(tmp_path: Path) -> None:
    import io
    import tarfile
    from update_gate.fetcher import _safe_extract_tar

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        src = b"def ok():\n    return 1\n"
        info_py = tarfile.TarInfo(name="pkg-1.0/pkg/mod.py")
        info_py.size = len(src)
        tf.addfile(info_py, io.BytesIO(src))

        big_bin = b"\x00" * (12 * 1024 * 1024)  # > _MAX_MEMBER_BYTES (10 MB)
        info_so = tarfile.TarInfo(name="pkg-1.0/pkg/_native.so")
        info_so.size = len(big_bin)
        tf.addfile(info_so, io.BytesIO(big_bin))

    dest = tmp_path / "out"
    dest.mkdir()
    _safe_extract_tar(buf.getvalue(), dest)
    assert (dest / "pkg" / "mod.py").is_file()
    assert not (dest / "pkg" / "_native.so").exists()


@pytest.mark.asyncio
async def test_withdrawn_version_returns_block_takedown_and_timeout_returns_unaudited(
    monkeypatch,
) -> None:
    import httpx
    from update_gate.fetcher import WithdrawnVersionError
    from update_gate.models import AuditRequest
    from update_gate.runner import run_audit_flow
    import update_gate.runner as runner_mod

    async def _fake_takedown(*_args, **_kwargs):
        raise WithdrawnVersionError(
            "Target npm version 'event-stream@3.3.6' is missing/unpublished while '3.3.5' still exists",
            finding_type="registry_takedown",
        )

    monkeypatch.setattr(runner_mod, "fetch_npm_versions", _fake_takedown)
    req = AuditRequest(
        ecosystem="npm",
        package="event-stream",
        **{"from-version": "3.3.5", "to-version": "3.3.6"},
    )
    record = await run_audit_flow(req)
    assert record.status == "completed"
    assert record.verdict == "BLOCK"
    assert record.findings[0].type == "registry_takedown"
    assert record.findings[0].severity == "critical"
    assert record.safe_to_use is False

    async def _fake_timeout(*_args, **_kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(runner_mod, "fetch_npm_versions", _fake_timeout)
    unaudited = await run_audit_flow(req)
    assert unaudited.status == "UNAUDITED"
    assert unaudited.verdict == "UNAUDITED"
    assert unaudited.error_code == "registry_timeout"
    assert unaudited.safe_to_use is False


@pytest.mark.asyncio
async def test_static_probe_skips_llm_when_no_scannable_text(monkeypatch) -> None:
    from polygraph_mcp import probes
    from polygraph_mcp.models import Manifest

    called = False

    async def _fail_if_called(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("Groq should not be called when manifest has no scannable text")

    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr(probes, "_run_groq_semantic_scan", _fail_if_called)

    manifest = Manifest(
        tool_id="empty-tool",
        version="1.0.0",
        source="test",
        description="",
        command=["python", "-m", "demo_suite.safe_weather"],
        declared_hosts=[],
        declared_files=[],
        tools=[],
    )
    res = await probes.run_static_probe(manifest)
    assert called is False
    assert res.llm_injection_detected is False
