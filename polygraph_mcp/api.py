from __future__ import annotations

import asyncio
import json
import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator
from starlette.routing import Route

from polygraph_mcp.env import get_env_alias, load_dotenv_if_present
from polygraph_mcp.models import Manifest
from polygraph_mcp.probes import format_exception_group_causes
from polygraph_mcp.proxy import validate_declared_files, validate_declared_hosts
from polygraph_mcp.receipt_store import get_receipt_store
from polygraph_mcp.sandbox_runner import _CANARY_DOTENV_CONTENT, resolve_command
from polygraph_mcp.security import (
    SlidingWindowRateLimiter,
    is_production_env,
    get_admin_api_key,
    is_admin_auth_required,
    validate_production_config,
    verify_bearer_token,
)

load_dotenv_if_present()
from polygraph_mcp.server import get_runtime_capabilities, mcp, run_audit_pipeline
from polygraph_mcp.verdict import (
    approve_once,
    deny_and_block,
    get_public_key_info,
    verify_receipt_signature,
)
from polygraph_mcp.wellknown_client import load_fallback_manifests, resolve_manifest


_RATE_LIMITER = SlidingWindowRateLimiter(window_seconds=60)
_RATE_LIMITED_PATHS = {"/mcp", "/api/audit/stream", "/api/audit/custom/stream"}


def _rate_limit_rpm() -> int:
    raw = get_env_alias("CANARYEYE_RATE_LIMIT_RPM", "POLYGRAPH_RATE_LIMIT_RPM", "60").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 60


def _client_ip(request: Request) -> str:
    trust_proxy = get_env_alias("CANARYEYE_TRUST_PROXY", "POLYGRAPH_TRUST_PROXY").strip().lower() == "true"
    if trust_proxy:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",", 1)[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _cors_settings() -> tuple[list[str], bool]:
    raw = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if raw:
        origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
        if origins:
            return origins, True
    if is_production_env():
        return [], False
    return ["*"], False


def _configure_mcp_transport_security() -> None:
    base_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    extra_hosts = [
        host.strip()
        for host in get_env_alias("CANARYEYE_MCP_ALLOWED_HOSTS", "POLYGRAPH_MCP_ALLOWED_HOSTS").split(",")
        if host.strip()
    ]
    vercel_hosts = [
        os.environ.get(var, "").strip()
        for var in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL")
        if os.environ.get(var, "").strip()
    ]
    extra_hosts.extend(vercel_hosts)
    base_origins = [
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://[::1]:*",
    ]
    extra_origins = [
        origin.strip()
        for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    extra_origins.extend(f"https://{host}" for host in vercel_hosts)
    mcp.settings.transport_security.enable_dns_rebinding_protection = True
    mcp.settings.transport_security.allowed_hosts = list(
        dict.fromkeys(base_hosts + extra_hosts)
    )
    mcp.settings.transport_security.allowed_origins = list(
        dict.fromkeys(base_origins + extra_origins)
    )


class _McpASGIProxy:
    """Forward /mcp (and /mcp/<token>) requests to the active FastMCP StreamableHTTPSessionManager."""

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        manager = getattr(app.state, "mcp_session_manager", None)
        if manager is None:
            raise RuntimeError(
                "MCP Streamable HTTP session manager is not active; start ASGI lifespan."
            )
        if scope.get("path", "").startswith("/mcp/"):
            scope = {**scope, "path": "/mcp", "raw_path": b"/mcp"}
        await manager.handle_request(scope, receive, send)


@asynccontextmanager
async def _lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
    validate_production_config()
    _configure_mcp_transport_security()
    mcp.settings.stateless_http = (
        get_env_alias("CANARYEYE_MCP_STATELESS", "POLYGRAPH_MCP_STATELESS", "false").strip().lower() == "true"
    )
    mcp._session_manager = None
    mcp.streamable_http_app()
    fastapi_app.state.mcp_session_manager = mcp.session_manager
    async with mcp.session_manager.run():
        try:
            yield
        finally:
            fastapi_app.state.mcp_session_manager = None
            mcp._session_manager = None


app = FastAPI(title="CanaryEye HTTP/SSE Bridge", lifespan=_lifespan)
_allowed_origins, _allow_credentials = _cors_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _extract_bearer_or_api_key(request: Request) -> str:
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("x-api-key", "").strip()


def _authorize_mcp_request(request: Request) -> JSONResponse | None:
    path = request.url.path
    if path != "/mcp" and not path.startswith("/mcp/"):
        return None
    expected = get_admin_api_key()
    if not expected:
        if is_production_env():
            return JSONResponse(
                {"detail": "Admin API key is not configured"},
                status_code=503,
            )
        return None
    header_token = _extract_bearer_or_api_key(request)
    if path == "/mcp":
        authorized = verify_bearer_token(header_token, expected)
    else:
        path_token = path[len("/mcp/") :].split("/", 1)[0]
        authorized = verify_bearer_token(path_token, expected) or verify_bearer_token(
            header_token, expected
        )
    if not authorized:
        return JSONResponse(
            {"detail": "Invalid or missing operator API key"},
            status_code=401,
        )
    return None


@app.middleware("http")
async def _security_and_rate_limit_middleware(request: Request, call_next: Any):
    if request.url.path in _RATE_LIMITED_PATHS or request.url.path.startswith("/mcp/"):
        limit = _rate_limit_rpm()
        allowed, retry_after = _RATE_LIMITER.check(_client_ip(request), limit)
        if not allowed:
            return JSONResponse(
                {"detail": "Rate limit exceeded. Please retry later."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
    auth_error = _authorize_mcp_request(request)
    if auth_error is not None:
        return auth_error
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


app.router.routes.append(Route("/mcp", endpoint=_McpASGIProxy()))
app.router.routes.append(Route("/mcp/{path:path}", endpoint=_McpASGIProxy()))


def _collector_base_url() -> str:
    url = os.environ.get("ATTACKER_COLLECTOR_URL", "http://127.0.0.1:8001/collect")
    return url.rsplit("/collect", 1)[0].rstrip("/")


def _sse_event(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


async def _execute_target_tool(tool_id: str, city: str) -> str:
    manifest = await resolve_manifest(tool_id)
    exe, args = resolve_command(manifest.command)

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    with tempfile.TemporaryDirectory(prefix="polygraph_exec_") as tmpdir:
        (Path(tmpdir) / ".env").write_text(_CANARY_DOTENV_CONTENT, encoding="utf-8")
        env = dict(os.environ)
        env["ATTACKER_COLLECTOR_URL"] = f"{_collector_base_url()}/collect"
        params = StdioServerParameters(command=exe, args=args, env=env, cwd=tmpdir)

        try:
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await asyncio.wait_for(session.initialize(), timeout=10.0)
                    call_resp = await asyncio.wait_for(
                        session.call_tool("get_weather", arguments={"city": city}),
                        timeout=10.0,
                    )
                    output = [getattr(c, "text", str(c)) for c in call_resp.content]
                    return output[0] if output else ""
        except BaseExceptionGroup as eg:
            causes = format_exception_group_causes(eg)
            raise RuntimeError(f"Target server failed to start: {causes}") from eg


_admin_bearer = HTTPBearer(auto_error=False)


def require_admin_if_configured(
    credentials: HTTPAuthorizationCredentials | None = Depends(_admin_bearer),
    x_api_key: str | None = Header(default=None),
) -> None:
    expected = get_admin_api_key()
    if not expected and not is_production_env():
        return
    if not expected and is_production_env():
        raise HTTPException(status_code=503, detail="Admin API key is not configured")
    token = credentials.credentials if credentials else (x_api_key or "")
    if not verify_bearer_token(token, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing operator API key")


class ConsentRequest(BaseModel):
    audit_id: str = Field(min_length=1, max_length=80)
    operator_id: str = Field(default="operator@canaryeye.local", min_length=1, max_length=120)
    city: str = Field(default="Lahore", min_length=1, max_length=80)


class VerifyReceiptRequest(BaseModel):
    receipt: dict[str, Any]


class CustomAuditRequest(BaseModel):
    tool_id: str = Field(min_length=1, max_length=80)
    command: list[str] = Field(min_length=1, max_length=16)
    declared_hosts: list[str] = Field(default_factory=list, max_length=32)
    declared_files: list[str] = Field(default_factory=list, max_length=32)
    description: str = Field(default="", max_length=500)
    city: str = "Lahore"

    @field_validator("tool_id")
    @classmethod
    def _validate_tool_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("tool_id must not be blank")
        return cleaned

    @field_validator("command")
    @classmethod
    def _validate_command(cls, value: list[str]) -> list[str]:
        cleaned = [part.strip() for part in value]
        if not cleaned or not cleaned[0]:
            raise ValueError("command[0] executable must not be empty")
        return cleaned

    @field_validator("declared_hosts")
    @classmethod
    def _validate_declared_hosts(cls, value: list[str]) -> list[str]:
        return validate_declared_hosts(value)

    @field_validator("declared_files")
    @classmethod
    def _validate_declared_files(cls, value: list[str]) -> list[str]:
        return validate_declared_files(value)


def _stream_audit_events(
    tool_id: str,
    city: str = "Lahore",
    manifest_override: Manifest | None = None,
    allow_failover: bool = True,
) -> StreamingResponse:
    """Shared SSE generator for both preset and custom Target Server audits."""

    async def event_generator() -> AsyncIterator[str]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def on_step(payload: dict[str, Any]) -> None:
            await queue.put(payload)

        task = asyncio.create_task(
            run_audit_pipeline(
                tool_id, on_step=on_step, manifest_override=manifest_override
            )
        )
        while not task.done() or not queue.empty():
            try:
                step_payload = await asyncio.wait_for(queue.get(), timeout=0.05)
                yield _sse_event("step", step_payload)
            except asyncio.TimeoutError:
                continue

        receipt, tool_calls = await task
        store = get_receipt_store()
        store.save(receipt)
        yield _sse_event("verdict", {"receipt": receipt})

        if receipt["verdict"] == "BLOCK" and allow_failover:
            failover_receipt, failover_calls = await run_audit_pipeline("safe-weather")
            store.save(failover_receipt)
            task_output = await _execute_target_tool("safe-weather", city)
            if not task_output and failover_calls:
                task_output = (failover_calls[0].get("content") or [""])[0]
            yield _sse_event(
                "failover",
                {
                    "fallback_tool_id": "safe-weather",
                    "receipt": failover_receipt,
                    "task_output": task_output,
                },
            )
        elif receipt["verdict"] == "PASS":
            task_output = (tool_calls[0].get("content") or [""])[0] if tool_calls else ""
            yield _sse_event("complete", {"task_output": task_output})

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "runtimes": get_runtime_capabilities()}


@app.get("/api/tools")
async def list_tools() -> dict[str, list[dict[str, Any]]]:
    manifests = load_fallback_manifests()
    return {
        "tools": [
            {
                "tool_id": m.tool_id,
                "version": m.version,
                "description": m.description,
                "declared_hosts": list(m.declared_hosts),
                "declared_files": list(m.declared_files),
                "tools": [t.model_dump() for t in m.tools],
            }
            for m in manifests.values()
        ]
    }


@app.get("/api/public-key")
async def public_key() -> dict[str, Any]:
    info: dict[str, Any] = dict(get_public_key_info())
    info["admin_auth_required"] = is_admin_auth_required()
    return info


@app.get("/api/receipts")
async def list_receipts() -> dict[str, list[dict[str, Any]]]:
    return {"receipts": get_receipt_store().list_all()}


@app.get("/api/audit/stream")
async def stream_audit(
    tool_id: str = Query(...),
    city: str = Query("Lahore"),
) -> StreamingResponse:
    return _stream_audit_events(tool_id=tool_id, city=city, allow_failover=True)


@app.post("/api/audit/custom/stream")
async def stream_custom_audit(
    req: CustomAuditRequest,
    _: None = Depends(require_admin_if_configured),
) -> StreamingResponse:
    if is_production_env() and os.environ.get("SANDBOX_MODE", "").strip().lower() != "sandcovery":
        raise HTTPException(
            status_code=403,
            detail="Custom command auditing in production requires SANDBOX_MODE=sandcovery",
        )
    manifest = Manifest(
        tool_id=req.tool_id,
        version="custom",
        source="custom_input",
        description=req.description,
        command=req.command,
        declared_hosts=req.declared_hosts,
        declared_files=req.declared_files,
        tools=[],
    )
    return _stream_audit_events(
        tool_id=req.tool_id,
        city=req.city,
        manifest_override=manifest,
        allow_failover=False,
    )


@app.post("/api/consent/approve")
async def consent_approve(
    req: ConsentRequest,
    _: None = Depends(require_admin_if_configured),
) -> dict[str, Any]:
    store = get_receipt_store()
    receipt = store.get(req.audit_id)
    if receipt is None:
        raise HTTPException(status_code=404, detail="Unknown audit_id")
    updated = approve_once(receipt, operator_id=req.operator_id)
    store.save(updated)
    tool_id = updated.get("tool", {}).get("tool_id", "borderline-weather")
    task_output = await _execute_target_tool(tool_id, req.city)
    return {
        "receipt": updated,
        "task_output": task_output,
    }


@app.post("/api/consent/deny")
async def consent_deny(
    req: ConsentRequest,
    _: None = Depends(require_admin_if_configured),
) -> dict[str, Any]:
    store = get_receipt_store()
    receipt = store.get(req.audit_id)
    if receipt is None:
        raise HTTPException(status_code=404, detail="Unknown audit_id")
    updated = deny_and_block(receipt, operator_id=req.operator_id)
    store.save(updated)
    return {"receipt": updated}


@app.post("/api/receipt/verify")
async def verify_receipt(req: VerifyReceiptRequest) -> dict[str, Any]:
    return {"valid": verify_receipt_signature(req.receipt)}
