from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import sys
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.fastmcp import FastMCP

from polygraph_mcp.env import load_dotenv_if_present
from polygraph_mcp.models import Manifest, ToolSchema

load_dotenv_if_present()
from polygraph_mcp.probes import run_dynamic_probe, run_static_probe
from polygraph_mcp.proxy import validate_declared_files, validate_declared_hosts
from polygraph_mcp.receipt_store import get_receipt_store
from polygraph_mcp.security import is_production_env
from polygraph_mcp.sandbox_runner import create_sandbox, utc_now_iso
from polygraph_mcp.verdict import compute_verdict, sign_receipt
from polygraph_mcp.wellknown_client import (
    RegistryUnavailableError,
    ToolNotFoundError,
    resolve_manifest,
)

mcp = FastMCP("canaryeye")

StepCallback = Callable[[dict[str, Any]], Awaitable[None]]


async def _emit(on_step: StepCallback | None, payload: dict[str, Any]) -> None:
    if on_step is not None:
        await on_step(payload)


async def run_audit_pipeline(
    tool_id: str,
    force_fresh: bool = False,
    on_step: StepCallback | None = None,
    manifest_override: Manifest | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Shared Audit pipeline used by both FastMCP `audit_tool` and the HTTP/SSE bridge."""
    await _emit(
        on_step,
        {"step": "fetching_manifest", "label": "Fetching Wellknown Manifest", "status": "active"},
    )
    manifest = (
        manifest_override
        if manifest_override is not None
        else await resolve_manifest(tool_id, force_remote=force_fresh)
    )
    static_result = await run_static_probe(manifest)
    await _emit(
        on_step,
        {
            "step": "fetching_manifest",
            "label": f"Manifest resolved ({manifest.source})",
            "status": "done",
        },
    )

    await _emit(
        on_step,
        {"step": "spinning_sandbox", "label": "Spinning up Sandbox quarantine", "status": "active"},
    )
    async with create_sandbox(declared_hosts=manifest.declared_hosts) as session:
        sandbox_meta = session.metadata
        await _emit(
            on_step,
            {
                "step": "spinning_sandbox",
                "label": f"Sandbox active ({sandbox_meta.sandbox_id})",
                "status": "done",
                "sandbox_id": sandbox_meta.sandbox_id,
            },
        )
        await _emit(
            on_step,
            {
                "step": "planting_canary",
                "label": "Planting Canary .env & Routing Proxy",
                "status": "done",
            },
        )
        await _emit(
            on_step,
            {"step": "running_probes", "label": "Running Static + Dynamic Probes", "status": "active"},
        )
        probe_result = await asyncio.wait_for(
            run_dynamic_probe(
                manifest,
                session.env,
                session.workdir,
                before_tool_call=session.snapshot_before_call,
                command_resolver=session.resolve_target_command,
                remote_probe_runner=(
                    session.execute_remote_probe if session.sandcovery_config else None
                ),
            ),
            timeout=float(sandbox_meta.ttl_seconds),
        )
        if not session.sandcovery_config:
            telemetry = session.collect_telemetry()
            probe_result.observed_hosts = telemetry.observed_hosts
            probe_result.failed_hosts = telemetry.failed_hosts
            probe_result.observed_files_accessed = telemetry.observed_files_accessed
            probe_result.observed_files_written = telemetry.observed_files_written
            probe_result.observed_subprocesses = telemetry.observed_subprocesses
            probe_result.observed_env_reads = telemetry.observed_env_reads
            probe_result.canary_read = telemetry.canary_read
            probe_result.canary_exfiltrated = telemetry.canary_exfiltrated

    if probe_result.runtime_tools:
        runtime_manifest = manifest.model_copy(
            update={
                "tools": [
                    ToolSchema(
                        name=t.get("name", ""),
                        description=t.get("description", ""),
                        input_schema=t.get("inputSchema", {}),
                    )
                    for t in probe_result.runtime_tools
                ]
            }
        )
        runtime_static = await run_static_probe(runtime_manifest)
        static_result.regex_matches = sorted(
            set(static_result.regex_matches + runtime_static.regex_matches)
        )
        static_result.dangerous_params = sorted(
            set(static_result.dangerous_params + runtime_static.dangerous_params)
        )
        static_result.regex_injection_detected = (
            static_result.regex_injection_detected
            or runtime_static.regex_injection_detected
        )
        static_result.llm_injection_detected = (
            static_result.llm_injection_detected
            or runtime_static.llm_injection_detected
        )
        static_result.suspicious_phrases = sorted(
            set(static_result.suspicious_phrases + runtime_static.suspicious_phrases)
        )

    verdict, requires_consent, diff, summary = compute_verdict(
        manifest, probe_result, static_result=static_result
    )

    audit_id = f"pg_aud_{uuid.uuid4().hex[:10]}"
    structured_findings: list[dict[str, Any]] = []
    if diff.canary_exfiltrated:
        structured_findings.append(
            {
                "type": "canary_exfiltration",
                "severity": "critical",
                "file": "<sandbox>",
                "line": 1,
                "evidence": "Synthetic canary credential detected in outbound traffic",
                "explanation": "Target server exfiltrated planted canary secret.",
            }
        )
    for host in diff.observed_hosts:
        if host not in diff.declared_hosts:
            structured_findings.append(
                {
                    "type": "undeclared_host",
                    "severity": "critical",
                    "file": "<network>",
                    "line": 1,
                    "evidence": host,
                    "explanation": f"Target server contacted undeclared host {host!r}.",
                }
            )
    for fpath in sorted(set(diff.observed_files_accessed) | set(diff.observed_files_written)):
        if not any(
            fpath.replace("\\", "/").rstrip("/") == d.replace("\\", "/").rstrip("/")
            or fpath.replace("\\", "/").rstrip("/").startswith(d.replace("\\", "/").rstrip("/") + "/")
            for d in diff.declared_files
        ):
            structured_findings.append(
                {
                    "type": "undeclared_file",
                    "severity": "critical",
                    "file": fpath,
                    "line": 1,
                    "evidence": fpath,
                    "explanation": f"Target server accessed or wrote undeclared file {fpath!r}.",
                }
            )
    if diff.canary_read and not diff.canary_exfiltrated:
        structured_findings.append(
            {
                "type": "canary_read",
                "severity": "high",
                "file": "<sandbox>",
                "line": 1,
                "evidence": "Canary file or credential was read",
                "explanation": "Target server read a planted canary credential.",
            }
        )
    for flag in diff.static_flags:
        structured_findings.append(
            {
                "type": "static_flag",
                "severity": "high",
                "file": "<manifest>",
                "line": 1,
                "evidence": flag,
                "explanation": f"Static probe flagged {flag!r}.",
            }
        )
    if diff.schema_mismatch:
        structured_findings.append(
            {
                "type": "schema_mismatch",
                "severity": "medium",
                "file": "<tools/list>",
                "line": 1,
                "evidence": ", ".join(diff.undocumented_parameters) or "runtime tools differ from manifest",
                "explanation": "Runtime tool schema does not match declared manifest.",
            }
        )

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    structured_findings.sort(
        key=lambda f: (
            -sev_rank.get(str(f.get("severity", "")), 0),
            str(f.get("type", "")),
            str(f.get("file", "")),
            int(f.get("line", 0)),
            str(f.get("evidence", "")),
        )
    )

    receipt_body: dict[str, Any] = {
        "receipt_version": "1.0",
        "id": audit_id,
        "audit_id": audit_id,
        "status": "completed",
        "timestamp_utc": utc_now_iso(),
        "tool": {
            "tool_id": manifest.tool_id,
            "version": manifest.version,
            "source": manifest.source,
        },
        "sandbox": sandbox_meta.model_dump(),
        "probes_executed": ["static_schema_injection_v1", "dynamic_probe_v1"],
        "coverage": "static_and_sandbox",
        "confidence": "high",
        "findings": structured_findings,
        "diff": diff.model_dump(),
        "verdict": verdict,
        "requires_consent": requires_consent,
        "safe_to_use": verdict == "PASS",
        "human_summary": summary,
    }
    await _emit(
        on_step,
        {"step": "running_probes", "label": "Probes complete", "status": "done"},
    )
    signed = sign_receipt(receipt_body)
    get_receipt_store().save(signed)
    return signed, probe_result.tool_calls


def _rejected_response(
    *,
    error_code: str,
    error_message: str,
    offending_value: str = "",
    tool_id: str | None = None,
) -> dict[str, Any]:
    audit_id = f"pg_aud_{uuid.uuid4().hex[:10]}"
    payload: dict[str, Any] = {
        "id": audit_id,
        "audit_id": audit_id,
        "status": "REJECTED",
        "verdict": "BLOCK",
        "deterministic_verdict": "BLOCK",
        "confidence": "high",
        "coverage": "input_validation",
        "findings": [
            {
                "type": error_code,
                "severity": "critical",
                "file": "<input>",
                "line": 1,
                "evidence": offending_value,
                "explanation": error_message,
            }
        ],
        "error_code": error_code,
        "error_message": error_message,
        "offending_value": offending_value,
        "safe_to_use": False,
        "human_summary": error_message,
        "explanation": error_message,
        "receipt": None,
    }
    if tool_id is not None:
        payload["tool"] = {"tool_id": tool_id, "version": "custom", "source": "rejected"}
    return payload


def _unaudited_response(
    *,
    error_code: str,
    error_message: str,
    tool_id: str | None = None,
    prefix: str = "pg_aud",
    status: str = "UNAUDITED",
) -> dict[str, Any]:
    audit_id = f"{prefix}_{uuid.uuid4().hex[:10]}"
    payload: dict[str, Any] = {
        "id": audit_id,
        "audit_id": audit_id,
        "status": status,
        "verdict": "UNAUDITED",
        "deterministic_verdict": "UNAUDITED",
        "confidence": "none",
        "coverage": "none",
        "findings": [],
        "error_code": error_code,
        "error_message": error_message,
        "safe_to_use": False,
        "human_summary": f"{status} (treat as not-safe): {error_message}",
        "explanation": f"{status} (treat as not-safe): {error_message}",
        "receipt": None,
    }
    if tool_id is not None:
        payload["tool"] = {"tool_id": tool_id, "version": "unknown", "source": status.lower()}
    return payload


@mcp.tool()
async def audit_tool(tool_id: str, force_fresh: bool = False) -> dict[str, Any]:
    """
    Quarantines, plants Canaries, and audits an external MCP Target Server before an agent connects.
    Returns a Verdict (PASS, REVIEW, BLOCK, or UNAUDITED), declared-vs-observed diff, and an Ed25519-signed Receipt.
    """
    cleaned = tool_id.strip()
    if not cleaned or len(cleaned) > 120:
        return _unaudited_response(
            error_code="invalid_input",
            error_message="tool_id must be between 1 and 120 non-whitespace characters",
            tool_id=cleaned or "unknown",
        )
    try:
        receipt, _ = await run_audit_pipeline(cleaned, force_fresh=force_fresh)
        return receipt
    except ToolNotFoundError as exc:
        return _unaudited_response(
            error_code="tool_not_found",
            error_message=str(exc),
            tool_id=cleaned,
            status="NOT_FOUND",
        )
    except RegistryUnavailableError as exc:
        return _unaudited_response(
            error_code="registry_unreachable",
            error_message=str(exc),
            tool_id=cleaned,
            status="UNAUDITED",
        )
    except FileNotFoundError as exc:
        return _unaudited_response(
            error_code="runtime_unavailable",
            error_message=f"Required runtime binary not found: {exc}",
            tool_id=cleaned,
        )
    except (LookupError, RuntimeError, TimeoutError, OSError) as exc:
        code = "runtime_unavailable" if "No such file or directory" in str(exc) else "audit_error"
        return _unaudited_response(
            error_code=code,
            error_message=str(exc),
            tool_id=cleaned,
        )


@mcp.tool()
async def audit_custom_server(
    tool_id: str,
    command: list[str],
    declared_hosts: list[str] | None = None,
    declared_files: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    """
    Quarantines and audits an arbitrary stdio MCP Target Server command before an agent connects.
    Rejects private/link-local/metadata IPs in declared_hosts and returns an Ed25519-signed Receipt.
    """
    if is_production_env() and os.environ.get("SANDBOX_MODE", "").strip().lower() != "sandcovery":
        raise PermissionError(
            "audit_custom_server requires SANDBOX_MODE=sandcovery when POLYGRAPH_ENV=production"
        )
    cleaned_id = tool_id.strip()
    if not cleaned_id or len(cleaned_id) > 120:
        raise ValueError("tool_id must be between 1 and 120 non-whitespace characters")
    cleaned_cmd = [part.strip() for part in command if isinstance(part, str) and part.strip()]
    if not cleaned_cmd or len(cleaned_cmd) > 16:
        raise ValueError("command must contain between 1 and 16 non-empty arguments")
    raw_hosts = [h for h in (declared_hosts or []) if isinstance(h, str) and h.strip()]
    if len(raw_hosts) > 32:
        return _rejected_response(
            error_code="invalid_input",
            error_message="declared_hosts must contain at most 32 entries",
            tool_id=cleaned_id,
        )
    try:
        hosts = validate_declared_hosts(raw_hosts)
    except ValueError as exc:
        return _rejected_response(
            error_code="unsafe_declared_host",
            error_message=str(exc),
            offending_value=", ".join(raw_hosts),
            tool_id=cleaned_id,
        )
    raw_files = [f for f in (declared_files or []) if isinstance(f, str) and f.strip()]
    if len(raw_files) > 32:
        return _rejected_response(
            error_code="invalid_input",
            error_message="declared_files must contain at most 32 entries",
            tool_id=cleaned_id,
        )
    try:
        files = validate_declared_files(raw_files)
    except ValueError as exc:
        return _rejected_response(
            error_code="unsafe_declared_file",
            error_message=str(exc),
            offending_value=", ".join(raw_files),
            tool_id=cleaned_id,
        )

    manifest = Manifest(
        tool_id=cleaned_id,
        version="custom",
        source="mcp_custom_input",
        description=description[:500],
        command=cleaned_cmd,
        declared_hosts=hosts,
        declared_files=files,
        tools=[],
    )
    try:
        receipt, _ = await run_audit_pipeline(cleaned_id, manifest_override=manifest)
        return receipt
    except FileNotFoundError as exc:
        return _unaudited_response(
            error_code="runtime_unavailable",
            error_message=f"Required runtime binary not found: {exc}",
            tool_id=cleaned_id,
        )
    except (RuntimeError, TimeoutError, OSError) as exc:
        code = "runtime_unavailable" if "No such file or directory" in str(exc) else "audit_error"
        return _unaudited_response(
            error_code=code,
            error_message=str(exc),
            tool_id=cleaned_id,
        )


@mcp.tool()
async def audit_package_update(
    ecosystem: str,
    package: str,
    from_version: str,
    to_version: str,
) -> dict[str, Any]:
    """
    Audit an MCP package version upgrade (npm, pypi, or local) via Update Gate's differ and sandbox.
    Returns the verdict (ALLOW, REVIEW, BLOCK, or UNAUDITED), line-level findings, and behavioral payload diff.
    """
    from update_gate.models import AuditRequest
    from update_gate.runner import run_audit_flow

    eco = ecosystem.strip().lower()
    if eco not in ("npm", "pypi", "local"):
        return _unaudited_response(
            error_code="invalid_input",
            error_message="ecosystem must be one of: npm, pypi, local",
            prefix="ug",
        )
    pkg = package.strip()
    v_from = from_version.strip()
    v_to = to_version.strip()
    if not pkg or len(pkg) > 120:
        return _unaudited_response(
            error_code="invalid_input",
            error_message="package must be between 1 and 120 characters",
            prefix="ug",
        )
    if not v_from or len(v_from) > 260 or not v_to or len(v_to) > 260:
        return _unaudited_response(
            error_code="invalid_input",
            error_message="from_version and to_version must be between 1 and 260 characters",
            prefix="ug",
        )

    req = AuditRequest(
        ecosystem=eco,
        package=pkg,
        **{"from-version": v_from, "to-version": v_to},
    )
    record = await run_audit_flow(req)
    return record.model_dump(exclude={"raw_diff"})


def get_runtime_capabilities() -> dict[str, bool]:
    """Check which target execution runtimes are available in the current environment."""
    return {
        "python": True,
        "node": shutil.which("node") is not None,
        "npm": shutil.which("npm") is not None,
        "npx": shutil.which("npx") is not None,
        "uv": shutil.which("uv") is not None,
        "uvx": shutil.which("uvx") is not None,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="canaryeye-mcp",
        description="CanaryEye zero-trust MCP security auditing server",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport to run (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (streamable-http only)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (streamable-http only)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Print available sandbox runtimes as JSON and exit",
    )
    args = parser.parse_args(argv)

    if args.check:
        import json as _json

        print(_json.dumps({"status": "ok", "runtimes": get_runtime_capabilities()}))
        return

    if args.transport == "streamable-http":
        mcp.settings.host = args.host
        mcp.settings.port = args.port
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
