"""Parametrized tests for Task 5: hardened declared_hosts, DNS pinning, and declared_files."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from polygraph_mcp.proxy import (
    resolve_and_validate_host,
    validate_declared_files,
    validate_declared_hosts,
)


@pytest.mark.parametrize(
    "bad_host",
    [
        "169.254.169.254",
        "10.0.0.5",
        "127.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "0.0.0.0",
        "fd00:ec2::254",
        "metadata.google.internal",
        "::1",
        "[::1]",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "localhost",
        "LOCALHOST",
        "localhost.",
        "api.localhost",
        "db.internal",
        "printer.local",
        "printer.local.",
        "https://api.example.com",
        "api.example.com:8443",
        "user@api.example.com",
        "user@127.0.0.1",
        "api.example.com/path",
        "127.0.0.1.nip.io",
        "localtest.me",
        "",
        "   ",
        "a" * 260 + ".example.com",
    ],
)
def test_validate_declared_hosts_rejects_hard_ssrf_variants(bad_host: str) -> None:
    with pytest.raises(ValueError, match="Unsafe"):
        validate_declared_hosts([bad_host])


def test_validate_declared_hosts_keeps_exact_error_style_for_core_ips() -> None:
    for core in ("169.254.169.254", "10.0.0.5", "127.0.0.1"):
        with pytest.raises(ValueError, match="Unsafe private or loopback host"):
            validate_declared_hosts([core])


def test_validate_declared_hosts_blocks_hostname_resolving_to_private_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_getaddrinfo(_host, _port, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(ValueError, match="Unsafe private or loopback host"):
        validate_declared_hosts(["rebind.example.com"])


@pytest.mark.asyncio
async def test_resolve_and_validate_host_pins_public_ip_and_blocks_rebind() -> None:
    class _Loop:
        def __init__(self, ip: str) -> None:
            self.ip = ip

        async def getaddrinfo(self, *_args, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (self.ip, 0))]

    import asyncio

    real_get_loop = asyncio.get_running_loop
    try:
        asyncio.get_running_loop = lambda: _Loop("93.184.216.34")
        blocked, pinned = await resolve_and_validate_host("example.com", block_loopback=True)
        assert blocked is False
        assert pinned == "93.184.216.34"

        asyncio.get_running_loop = lambda: _Loop("169.254.169.254")
        blocked2, pinned2 = await resolve_and_validate_host("example.com", block_loopback=True)
        assert blocked2 is True
        assert pinned2 is None

        class _MixedLoop:
            async def getaddrinfo(self, *_args, **_kwargs):
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
                ]

        asyncio.get_running_loop = lambda: _MixedLoop()
        blocked3, pinned3 = await resolve_and_validate_host("rebind-multi.example", block_loopback=True)
        assert blocked3 is True
        assert pinned3 is None
    finally:
        asyncio.get_running_loop = real_get_loop


@pytest.mark.parametrize(
    "bad_file",
    [
        "../secret.txt",
        "/tmp/../../etc/passwd",
        "~/.ssh/id_rsa",
        "~/.aws/credentials",
        "/etc/shadow",
        "/proc/self/environ",
        "/app/.env",
        "credentials.json",
        "foo\x00bar",
    ],
)
def test_validate_declared_files_rejects_traversal_and_sensitive_paths(bad_file: str) -> None:
    with pytest.raises(ValueError):
        validate_declared_files([bad_file])


def test_validate_declared_files_allows_normal_paths_and_rejects_escaping_symlink(
    tmp_path: Path,
) -> None:
    assert validate_declared_files(["/tmp/data.json"]) == ["/tmp/data.json"]

    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    subdir = tmp_path / "sub"
    subdir.mkdir()
    link = subdir / "escape.txt"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")
    with pytest.raises(ValueError, match="Escaping symlink"):
        validate_declared_files([str(link)])
