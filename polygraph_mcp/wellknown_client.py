from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

from polygraph_mcp.models import Manifest

_FALLBACK_PATH = Path(__file__).with_name("manifests_fallback.json")
_DEFAULT_WELLKNOWN_URL = "https://api.wellknown.dev/v1"
_MANIFEST_CACHE: dict[str, Manifest] = {}


class ToolNotFoundError(LookupError):
    """Raised when a requested tool_id does not exist in registry or fallback."""


class RegistryUnavailableError(RuntimeError):
    """Raised when the remote Wellknown registry is unreachable, 5xx, or returns malformed data."""


def clear_manifest_cache() -> None:
    _MANIFEST_CACHE.clear()


def load_fallback_manifests() -> dict[str, Manifest]:
    raw = json.loads(_FALLBACK_PATH.read_text(encoding="utf-8"))
    return {tool_id: Manifest(**data) for tool_id, data in raw.items()}


async def _fetch_remote_manifest(
    tool_id: str,
    api_key: str,
    base_url: str,
    http_client: httpx.AsyncClient | None = None,
) -> Manifest:
    url = f"{base_url.rstrip('/')}/tools/{tool_id}"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

    try:
        if http_client is not None:
            resp = await http_client.get(url, headers=headers, timeout=5.0)
        else:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        raise RegistryUnavailableError(f"Registry unreachable for {tool_id!r}: {exc}") from exc

    if resp.status_code == 404:
        raise ToolNotFoundError(f"Unknown Target Server tool_id: {tool_id!r}")
    if resp.status_code >= 500 or resp.status_code >= 400:
        raise RegistryUnavailableError(
            f"Registry returned HTTP {resp.status_code} for {tool_id!r}"
        )
    try:
        payload = resp.json()
        if not isinstance(payload, dict) or "command" not in payload:
            raise ValueError("Missing required manifest fields")
        payload["source"] = "wellknown"
        return Manifest(**payload)
    except Exception as exc:
        raise RegistryUnavailableError(
            f"Malformed manifest response from registry for {tool_id!r}: {exc}"
        ) from exc


async def resolve_manifest(
    tool_id: str,
    force_remote: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> Manifest:
    """Resolve a Target Server Manifest from cache, Wellknown API, or offline fallback."""
    if not force_remote and tool_id in _MANIFEST_CACHE:
        return _MANIFEST_CACHE[tool_id]

    manifests = load_fallback_manifests()
    offline_mode = os.environ.get("CANARYEYE_OFFLINE_MODE", "").strip().lower() in ("1", "true", "yes")
    api_key = os.environ.get("WELLKNOWN_API_KEY", "").strip()
    base_url = os.environ.get("WELLKNOWN_API_URL", "").strip() or _DEFAULT_WELLKNOWN_URL

    is_demo_id = tool_id in manifests
    if not offline_mode and api_key and (force_remote or not is_demo_id):
        try:
            resolved = await _fetch_remote_manifest(
                tool_id, api_key, base_url, http_client=http_client
            )
            _MANIFEST_CACHE[tool_id] = resolved
            return resolved
        except ToolNotFoundError:
            if is_demo_id and not force_remote:
                _MANIFEST_CACHE[tool_id] = manifests[tool_id]
                return manifests[tool_id]
            raise
        except RegistryUnavailableError:
            if is_demo_id:
                _MANIFEST_CACHE[tool_id] = manifests[tool_id]
                return manifests[tool_id]
            raise

    if is_demo_id:
        _MANIFEST_CACHE[tool_id] = manifests[tool_id]
        return manifests[tool_id]
    raise ToolNotFoundError(f"Unknown Target Server tool_id: {tool_id!r}")
