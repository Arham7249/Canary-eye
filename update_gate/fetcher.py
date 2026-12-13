from __future__ import annotations

import io
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from update_gate.differ import _TEXT_EXTENSIONS
from update_gate.http_transport import request_bytes, request_json

_MAX_MEMBER_BYTES = 10 * 1024 * 1024
_MAX_TOTAL_EXTRACT_BYTES = 50 * 1024 * 1024


def _is_diffable_member(target: Path) -> bool:
    return target.suffix.lower() in _TEXT_EXTENSIONS or target.name in (
        "package.json",
        "pyproject.toml",
    )


@dataclass
class FetchedPair:
    dir_a: Path
    dir_b: Path
    provenance_regression: bool = False
    yanked_reason: str | None = None
    deprecated_reason: str | None = None
    registry_signals: list[dict[str, str]] = field(default_factory=list)


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _major_version(ver: str) -> int | None:
    m = re.match(r"^v?(\d+)", ver.strip())
    return int(m.group(1)) if m else None


def _collect_release_signals(
    *,
    from_version: str,
    to_version: str,
    time_a: str | None,
    time_b: str | None,
    publisher_a: str | None,
    publisher_b: str | None,
    provenance_regression: bool,
) -> list[dict[str, str]]:
    signals: list[dict[str, str]] = []
    if provenance_regression:
        signals.append(
            {
                "type": "provenance_regression",
                "severity": "high",
                "evidence": f"Attestations/provenance present on {from_version} but missing on {to_version}",
                "explanation": "Release dropped build provenance/attestations compared to the previous version.",
            }
        )
    if publisher_a and publisher_b and publisher_a != publisher_b:
        signals.append(
            {
                "type": "maintainer_change",
                "severity": "high",
                "evidence": f"publisher changed: {publisher_a} -> {publisher_b}",
                "explanation": f"Package publisher changed from {publisher_a!r} to {publisher_b!r}.",
            }
        )
    dt_a = _parse_iso_dt(time_a)
    dt_b = _parse_iso_dt(time_b)
    if dt_a and dt_b:
        gap_days = (dt_b - dt_a).days
        if gap_days >= 365:
            signals.append(
                {
                    "type": "release_gap",
                    "severity": "medium",
                    "evidence": f"{gap_days} days between {from_version} and {to_version}",
                    "explanation": f"Long dormancy gap ({gap_days} days) before release {to_version}.",
                }
            )
    maj_a = _major_version(from_version)
    maj_b = _major_version(to_version)
    if maj_a is not None and maj_b is not None and (maj_b - maj_a) >= 10:
        signals.append(
            {
                "type": "abnormal_version",
                "severity": "medium",
                "evidence": f"major version jump: {from_version} -> {to_version}",
                "explanation": f"Unusually large major version jump ({from_version} -> {to_version}).",
            }
        )
    return signals


class WithdrawnVersionError(LookupError):
    """Raised when a requested package or target version is missing/unpublished from the registry."""

    def __init__(
        self,
        message: str,
        *,
        finding_type: str = "registry_takedown",
    ) -> None:
        super().__init__(message)
        self.finding_type = finding_type


def _resolve_safe_extract_path(dest_root: Path, raw_name: str, *, strip_leading: bool) -> Path:
    normalized = raw_name.replace("\\", "/")
    posix = PurePosixPath(normalized)
    if posix.is_absolute() or normalized.startswith("/"):
        raise ValueError(f"Unsafe absolute archive member path: {raw_name}")
    parts = [p for p in posix.parts if p not in ("", ".")]
    if strip_leading and len(parts) > 1:
        parts = parts[1:]
    if not parts or any(p == ".." or ":" in p for p in parts):
        raise ValueError(f"Unsafe archive member path: {raw_name}")
    target = (dest_root / Path(*parts)).resolve()
    if not target.is_relative_to(dest_root):
        raise ValueError(f"Archive member escapes destination directory: {raw_name}")
    return target


def _safe_extract_tar(raw_bytes: bytes, dest_dir: Path) -> None:
    dest_root = dest_dir.resolve()
    total_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            target = _resolve_safe_extract_path(dest_root, member.name, strip_leading=True)
            if not _is_diffable_member(target):
                continue
            if member.size < 0 or member.size > _MAX_MEMBER_BYTES:
                raise ValueError(f"Archive member exceeds size limit: {member.name}")
            total_bytes += member.size
            if total_bytes > _MAX_TOTAL_EXTRACT_BYTES:
                raise ValueError("Archive total extracted size exceeds limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is not None:
                data = extracted.read(_MAX_MEMBER_BYTES + 1)
                if len(data) > _MAX_MEMBER_BYTES:
                    raise ValueError(f"Archive member exceeds size limit: {member.name}")
                target.write_bytes(data)


def _safe_extract_zip(raw_bytes: bytes, dest_dir: Path) -> None:
    dest_root = dest_dir.resolve()
    total_bytes = 0
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = _resolve_safe_extract_path(dest_root, info.filename, strip_leading=False)
            if not _is_diffable_member(target):
                continue
            if info.file_size < 0 or info.file_size > _MAX_MEMBER_BYTES:
                raise ValueError(f"Archive member exceeds size limit: {info.filename}")
            total_bytes += info.file_size
            if total_bytes > _MAX_TOTAL_EXTRACT_BYTES:
                raise ValueError("Archive total extracted size exceeds limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as member_fp:
                data = member_fp.read(_MAX_MEMBER_BYTES + 1)
                if len(data) > _MAX_MEMBER_BYTES:
                    raise ValueError(f"Archive member exceeds size limit: {info.filename}")
                target.write_bytes(data)


async def fetch_npm_versions(
    package: str,
    from_version: str,
    to_version: str,
    dest_root: Path,
    http_client: httpx.AsyncClient | None = None,
) -> FetchedPair:
    """Fetch two npm package versions and detect attestation/provenance regression."""
    try:
        meta = await request_json(
            "GET", f"https://registry.npmjs.org/{package}", http_client=http_client, timeout=15.0
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise WithdrawnVersionError(
                f"npm package '{package}' returned 404 (unpublished or removed from registry)",
                finding_type="package_removed",
            ) from exc
        raise
    versions = meta.get("versions", {})
    if from_version in versions and to_version not in versions:
        raise WithdrawnVersionError(
            f"Target npm version '{package}@{to_version}' is missing/unpublished while '{from_version}' still exists (possible security takedown)",
            finding_type="registry_takedown",
        )
    if from_version not in versions or to_version not in versions:
        raise WithdrawnVersionError(
            f"Requested npm versions {from_version}->{to_version} not found for '{package}'",
            finding_type="registry_takedown",
        )

    ver_a_meta = versions[from_version]
    ver_b_meta = versions[to_version]
    dist_a = ver_a_meta.get("dist", {})
    dist_b = ver_b_meta.get("dist", {})
    provenance_regression = bool(dist_a.get("attestations")) and not bool(
        dist_b.get("attestations")
    )
    deprecated_raw = ver_b_meta.get("deprecated")
    deprecated_reason = str(deprecated_raw).strip() if deprecated_raw else None
    time_map = meta.get("time") or {}
    pub_a = ((ver_a_meta.get("_npmUser") or {}).get("name") or "").strip() or None
    pub_b = ((ver_b_meta.get("_npmUser") or {}).get("name") or "").strip() or None
    signals = _collect_release_signals(
        from_version=from_version,
        to_version=to_version,
        time_a=time_map.get(from_version),
        time_b=time_map.get(to_version),
        publisher_a=pub_a,
        publisher_b=pub_b,
        provenance_regression=provenance_regression,
    )

    dir_a = dest_root / "a"
    dir_b = dest_root / "b"
    dir_a.mkdir(parents=True, exist_ok=True)
    dir_b.mkdir(parents=True, exist_ok=True)

    _safe_extract_tar(await request_bytes(dist_a["tarball"], http_client=http_client), dir_a)
    _safe_extract_tar(await request_bytes(dist_b["tarball"], http_client=http_client), dir_b)
    return FetchedPair(
        dir_a=dir_a,
        dir_b=dir_b,
        provenance_regression=provenance_regression,
        deprecated_reason=deprecated_reason,
        registry_signals=signals,
    )


async def fetch_pypi_versions(
    package: str,
    from_version: str,
    to_version: str,
    dest_root: Path,
    http_client: httpx.AsyncClient | None = None,
) -> FetchedPair:
    """Fetch two PyPI package versions and detect provenance/attestation regression."""
    try:
        meta = await request_json(
            "GET", f"https://pypi.org/pypi/{package}/json", http_client=http_client, timeout=15.0
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise WithdrawnVersionError(
                f"PyPI package '{package}' returned 404 (removed from registry)",
                finding_type="package_removed",
            ) from exc
        raise
    releases = meta.get("releases", {})
    files_a = releases.get(from_version, [])
    files_b = releases.get(to_version, [])
    if files_a and not files_b:
        raise WithdrawnVersionError(
            f"Target PyPI version '{package}=={to_version}' is missing/removed while '{from_version}' still exists (possible security takedown)",
            finding_type="registry_takedown",
        )
    if not files_a or not files_b:
        raise WithdrawnVersionError(
            f"Requested PyPI versions {from_version}->{to_version} not found for '{package}'",
            finding_type="registry_takedown",
        )

    pick_a = next((f for f in files_a if f.get("packagetype") == "sdist"), files_a[0])
    pick_b = next((f for f in files_b if f.get("packagetype") == "sdist"), files_b[0])

    att_a = bool(pick_a.get("provenance"))
    att_b = bool(pick_b.get("provenance"))
    provenance_regression = att_a and not att_b
    yanked_reason: str | None = None
    if pick_b.get("yanked"):
        yanked_reason = str(pick_b.get("yanked_reason") or "Target release was yanked on PyPI")
    signals = _collect_release_signals(
        from_version=from_version,
        to_version=to_version,
        time_a=pick_a.get("upload_time_iso_8601"),
        time_b=pick_b.get("upload_time_iso_8601"),
        publisher_a=None,
        publisher_b=None,
        provenance_regression=provenance_regression,
    )

    dir_a = dest_root / "a"
    dir_b = dest_root / "b"
    dir_a.mkdir(parents=True, exist_ok=True)
    dir_b.mkdir(parents=True, exist_ok=True)

    for url, target_dir in ((pick_a["url"], dir_a), (pick_b["url"], dir_b)):
        raw = await request_bytes(url, http_client=http_client)
        if url.endswith(".tar.gz") or url.endswith(".tgz"):
            _safe_extract_tar(raw, target_dir)
        else:
            _safe_extract_zip(raw, target_dir)

    return FetchedPair(
        dir_a=dir_a,
        dir_b=dir_b,
        provenance_regression=provenance_regression,
        yanked_reason=yanked_reason,
        registry_signals=signals,
    )
