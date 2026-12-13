# CanaryEye — Zero-Trust MCP Sandbox & Lie Detector

**CanaryEye** is a zero-trust security auditing gateway for Model Context Protocol (MCP) servers and package updates, built for **Agent Stack 48**. Before an autonomous agent trusts or connects to an external **Target Server** or accepts a package upgrade, CanaryEye quarantines it in an ephemeral **Sandbox**, plants synthetic **Canary** credentials, runs **Static** and **Dynamic Probes**, enforces a deterministic **Verdict** (`PASS`, `REVIEW`, or `BLOCK`), and emits a tamper-evident **Ed25519-signed Receipt**.

---

## Key Capabilities

- **Dual-Probe MCP Auditing (`polygraph_mcp`)**
  - **Static Probe:** Deterministic regex prompt-injection & dangerous-parameter checks paired with Groq (`llama-3.3-70b-versatile`) semantic scanning (with offline fallback).
  - **Dynamic Probe & Canary Traps:** Runs stdio Target Servers inside a zero-trust Sandbox with stripped host environment variables, planted Canary files (`.env`, `.aws/credentials`, `.ssh/id_rsa`) and env vars, and an outbound logging proxy (`HTTP_PROXY`/`HTTPS_PROXY`) that blocks RFC1918/cloud-metadata SSRF and detects Canary exfiltration.
  - **Deterministic Verdicts & Ed25519 Receipts:** Strict `BLOCK > REVIEW > PASS` priority matrix (LLMs can never downgrade a tripwire), with one-time `REVIEW` human consent countersigning (`Approve Once` / `Deny & Block`).
- **Update Gate (`update_gate`)**
  - Payload-level version diffing (`from-version` → `to-version`) for npm and PyPI packages, detecting added recipient fields (e.g. `Bcc` backdoors like the `postmark-mcp` reconstruction), new URLs, env reads, tool-schema mutations, and provenance regressions, plus a differential Node preload hook (`node_hook.js`) that captures outbound request bodies with zero external egress.
- **Agent Console (`web_ui`)**
  - Next.js 15 dark-mode UI with **Connect & Audit** (one-click MCP configs for Antigravity, Claude Code, Cursor, OpenAI Codex, and Claude Desktop), live SSE audit streaming, Declared-vs-Observed Diff Matrix, Human Consent Gate, and **Receipts & Lab** with Ed25519 signature verification and tamper testing.

---

## Architecture

```mermaid
flowchart LR
    Agent["Agent / Judge (Claude, Cursor, Web UI)"] -->|/mcp or /api| Gateway["CanaryEye Gateway (FastAPI + FastMCP)"]
    Gateway -->|audit_tool / audit_custom_server| Sandbox["Ephemeral Sandbox (Subprocess / Docker)"]
    Sandbox -->|HTTP/HTTPS| Proxy["OutboundLoggingProxy (DNS-pinned, SSRF-blocked)"]
    Sandbox -->|Canary Traps| Canaries[".env, .aws/credentials, ~/.ssh/id_rsa, 169.254.169.254"]
    Gateway -->|audit_package_update| UpdateGate["Update Gate (AST/Diff + Node Hook + Registry Signals)"]
    Gateway --> Verdict["Deterministic Verdict + Ed25519 Receipt"]
```

## 3-Command Quickstart

```bash
pip install -e ".[dev]"
make verify
make run
```

---

## Repository Structure

| Path | Purpose |
| :--- | :--- |
| `polygraph_mcp/` | FastMCP server (`server.py`), FastAPI HTTP/SSE + `/mcp` bridge (`api.py`), Manifest resolver (`wellknown_client.py`), Sandbox & proxy (`sandbox_runner.py`, `proxy.py`), probes (`probes.py`), Ed25519 verdicts (`verdict.py`), Postgres/in-memory store (`receipt_store.py`), and production guards (`security.py`) |
| `update_gate/` | Payload-level package update auditor (`api.py`, `runner.py`, `differ.py`, `fetcher.py`, `sandbox_diff.py`, `node_hook.js`, `judge.py`, `wellknown_client.py`, `cli.py`) |
| `demo_suite/` | Deterministic demo targets (`malicious_weather.py`, `borderline_weather.py`, `safe_weather.py`) and `attacker_collector.py` (port `8001`) |
| `web_ui/` | Next.js 15 + TypeScript + Tailwind CSS dashboard (`/` and `/receipts`) |
| `scripts/` | Streamable-HTTP E2E smoke check (`smoke_mcp_http.py`) and live matrix runner (`live_smoke/`) |
| `tests/` | Automated `pytest` suite covering audits, probes, receipts, external adapters, Update Gate, and production security invariants |

---

## Quick Start

### 1. Install & Run Checks

```bash
python -m venv .venv
# Windows:
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest -q
# macOS / Linux:
# .venv/bin/pip install -e ".[dev]"
# .venv/bin/python -m pytest -q

cd web_ui && npm ci && npm run build
```

*(Note: If your machine sets `HTTP_PROXY`/`HTTPS_PROXY`, set `NO_PROXY=127.0.0.1,localhost` when running local loopback tests.)*

### 2. Start Local Services

Run in separate terminals (or use `docker compose up --build`):

```bash
uvicorn demo_suite.attacker_collector:app --port 8001
uvicorn polygraph_mcp.api:app --port 8000
cd web_ui && npm run dev
```

Open **http://localhost:3000** to run **Scenario A (`malicious-weather` → `BLOCK` + failover to `safe-weather`)** and **Scenario B (`borderline-weather` → `REVIEW` + Human Consent Gate)**.

### 3. Update Gate CLI & E2E Smoke Check

```bash
# Labeled Postmark BCC reconstruction & synthetic mutation benchmark
update-gate replay-postmark
update-gate eval

# Streamable-HTTP MCP end-to-end smoke check
python scripts/smoke_mcp_http.py
```

---

## Connect CanaryEye to Your Coding Agent

- **Streamable HTTP (`/mcp`)**:
  - **Antigravity** (`~/.gemini/config/mcp_config.json`): `{"mcpServers":{"canaryeye":{"serverUrl":"http://127.0.0.1:8000/mcp"}}}`
  - **Claude Code**: `claude mcp add --transport http canaryeye http://127.0.0.1:8000/mcp`
  - **Cursor** (`.cursor/mcp.json`): `{"mcpServers":{"canaryeye":{"url":"http://127.0.0.1:8000/mcp"}}}`
  - **OpenAI Codex**: `codex mcp add canaryeye --url http://127.0.0.1:8000/mcp`
- **Local Stdio (`canaryeye-mcp`)**:
  - **Claude Code**: `claude mcp add --transport stdio canaryeye -- uvx canaryeye-mcp`
  - **OpenAI Codex**: `codex mcp add canaryeye -- uvx canaryeye-mcp`

---

## Environment Variables & Production Hardening

Copy `.env.example` to `.env` (gitignored). Key variables:

- `CANARYEYE_ENV`: `development` (default) or `production` (enforces Ed25519 private key, >= 16-char admin key, non-wildcard CORS, and `sslmode=require` on remote Postgres)
- `CANARYEYE_ADMIN_API_KEY`: Bearer key for `/api/audit/custom/stream`, `/api/consent/approve`, and `/api/consent/deny`
- `SANDBOX_MODE`: `subprocess` (default local), `docker`, or `sandcovery` (`ALLOW_SUBPROCESS_SANDBOX=false` requires `sandcovery` + `SANDCOVERY_API_KEY`)
- `CANARYEYE_ED25519_PRIVATE_KEY` / `CANARYEYE_ED25519_PUBLIC_KEY`: Ed25519 signing/verification keys
- `GROQ_API_KEY`, `WELLKNOWN_API_KEY`, `SANDCOVERY_API_KEY`: Optional sponsor API keys (all have deterministic offline fallbacks)
- `DATABASE_URL`: Optional PostgreSQL URL for persistent receipt storage
- `UPDATE_GATE_API_KEY`: Bearer key for `update_gate.api` (dev default rejected in production)
- `WELLKNOWN_API_URL`: Registry base URL (default `https://api.wellknown.dev/v1`)
- `CANARYEYE_OFFLINE_MODE`: Set `true` to force offline sample registry (`polygraph_mcp/manifests_fallback.json`) without external network lookups

## MCP Tool Schemas & Unified Response Contract

CanaryEye exposes three MCP tools on `/mcp`:

1. `audit_tool(tool_id, force_fresh=False)`
2. `audit_custom_server(tool_id, command, declared_hosts=None, declared_files=None, description="")`
3. `audit_package_update(ecosystem, package, from_version, to_version)` (supports `npm`, `pypi`, and `local` directories, `.tar.gz`/`.tgz`/`.zip` tarballs, or built-in fixtures)

Every response (including takedowns and errors) returns a unified schema:

| Field | Values / Meaning |
| --- | --- |
| `status` | `completed`, `UNAUDITED`, `REJECTED`, or `NOT_FOUND` |
| `verdict` | Server audits: `PASS`, `REVIEW`, `BLOCK`, `UNAUDITED`; Package updates: `ALLOW`, `REVIEW`, `BLOCK`, `UNAUDITED` |
| `confidence` | `high`, `medium`, `low`, or `none` |
| `coverage` | `static_and_sandbox`, `static_only` (sandbox skipped; install/native/network changes capped at `REVIEW`), `registry_metadata` (takedown/removal), `input_validation` (`REJECTED`), or `none` |
| `findings` | Sorted by `(severity desc, type, file, line)` of `{type, severity, file, line, evidence, explanation}` |
| `safe_to_use` | `true` only when `verdict` is `PASS` or `ALLOW`; `false` for `REVIEW`, `BLOCK`, `UNAUDITED`, `REJECTED`, and `NOT_FOUND` |
| `error_code` / `error_message` | Present when `status` is `UNAUDITED`, `REJECTED`, or `NOT_FOUND` (`runtime_unavailable`, `tool_not_found`, `registry_unreachable`, `unsafe_declared_host`, `unsafe_declared_file`) |

### Package Update Verdict Policy

- **`BLOCK`**: At least 1 `critical` finding, or at least 2 `high` findings (corroborating evidence), or a registry takedown/removal (`registry_takedown` / `package_removed`).
- **`REVIEW`**: A single `high` finding, or at least 1 `medium` finding, or `provenance_regression` (including `static_only` packages with install/native/network changes).
- **`ALLOW`**: No `critical`/`high`/`medium` findings (`low`/informational findings remain listed in `findings[]` without changing the verdict).

## Threat Model & Known Limitations

- **What CanaryEye catches**: Undeclared outbound HTTP/HTTPS hosts, SSRF & DNS-rebinding attempts (RFC1918, CGNAT, IPv6/octal/hex/decimal/short IPv4, `*.nip.io`), canary file/env/metadata reads & exfiltration, undeclared file writes, subprocess spawns, prompt injection in tool schemas, registry takedowns/removals, and package-update supply-chain patterns (new dependencies, install scripts, obfuscated `eval`/decode-and-run, locale-gated destructive FS ops, import-time infinite loops, cryptominer spawns).
- **Known limitations**:
  - Serverless Python hosts (such as Vercel's Python runtime) do not include `node`/`npx` or `uvx`; on those hosts `audit_package_update` for npm runs with `coverage="static_only"` (capping install/native/network diffs at `REVIEW`) and `npx`/`uvx` custom servers fail closed with `status="UNAUDITED"` (`runtime_unavailable`). Run the included `Dockerfile` (`make sandbox-build`) for full Node + `uvx` execution.
  - Non-Python binaries that bypass `HTTP_PROXY`/`HTTPS_PROXY` with raw sockets are not intercepted unless run inside the network-isolated Docker sandbox.
  - Opaque TLS bodies on `CONNECT` tunnels cannot be inspected without TLS termination; CanaryEye still logs the destination host and blocks undeclared/private hosts.

## Judge Q&A

1. **What if the malicious package version is still live?**
   Update Gate downloads both versions into an isolated temp directory, runs added-line AST/regex diffing (`new_dependency`, `install_script`, `obfuscated_payload`, `env_read`, `destructive_file_op`, `infinite_loop`, `cryptominer_spawn`, `new_url`) plus the Node preload hook (`node_hook.js`) and registry provenance signals, and returns `BLOCK` or `REVIEW`.
2. **What about false positives?**
   Rules only inspect added lines in runtime code (ignoring `tests/`, `docs/`, `.md`, comments, Python docstrings, RegExp `.exec(`, and pre-existing minified code). `low`/informational findings (e.g. team maintainer rotations) never alter `ALLOW`.
3. **What happens when something can't be audited?**
   It fails closed: missing runtimes or unreachable registries return `status="UNAUDITED"` (`safe_to_use=false`); unknown tool IDs return `status="NOT_FOUND"` (`safe_to_use=false`); unsafe `declared_hosts`/`declared_files` return `status="REJECTED"`, `verdict="BLOCK"`.
4. **How do you prevent SSRF and DNS rebinding?**
   `validate_declared_hosts()` rejects private/loopback/CGNAT/link-local/metadata/IPv6/nonstandard IPv4 forms and smuggled URLs/ports/userinfo, resolves DNS, and `OutboundLoggingProxy` re-validates and pins the resolved public IP at connect time.
5. **How is the Ed25519 receipt verified?**
   Run `python -m polygraph_mcp.verify_receipt <receipt.json>` or `POST /api/receipt/verify`. Verification strips `signature` and `advisory_summary`, computes canonical JSON + SHA-256, and checks the Ed25519 signature against the pinned public key (`/api/public-key`).

> **Important:** `UNAUDITED` means the audit could not run (for example, a missing `npx`/`uvx` runtime or unreachable registry). Callers MUST treat `UNAUDITED` as **not-safe** and never as `ALLOW`/`PASS`.

## Verifying Ed25519 Receipt Signatures

Receipts from `audit_tool` and `audit_custom_server` include a `signature` block (`algorithm: "Ed25519"`, `public_key_id`, `public_key_hex`, `payload_hash_sha256`, `sig_hex`).

1. Fetch the pinned public key from `GET /api/public-key` (or `CANARYEYE_ED25519_PUBLIC_KEY`).
2. Strip `signature` and `advisory_summary` from the receipt JSON, serialize with canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`), and verify the SHA-256 digest and Ed25519 signature against the pinned public key (or call `POST /api/receipt/verify`).

## Running Tests & Building the Sandbox Image

```bash
# One-command hackathon verification suite (prints pass/fail table & writes .scratch/verify_report.md)
make verify

# Python unit/corpus/determinism suite
python -m pytest -q -m "not integration"

# Web UI typecheck + production build
cd web_ui && npm run build

# Build the hardened sandbox container image (Python 3.12 + Node.js 20 npm/npx + uv/uvx)
bash scripts/setup_sandbox.sh
```
