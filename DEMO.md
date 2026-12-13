# CanaryEye 3-Minute Demo Script

Run these five steps in order (via MCP in Claude/Cursor or `https://canary-eye.vercel.app`):

## 1. Block Known-Bad Takedowns (`event-stream` & `ultralytics`)
- Call `audit_package_update(ecosystem="npm", package="event-stream", from_version="3.3.5", to_version="3.3.6")`
  - **Expected**: `status="completed"`, `verdict="BLOCK"`, `coverage="registry_metadata"`, `safe_to_use=false`, finding `type="registry_takedown"`.
- Call `audit_package_update(ecosystem="pypi", package="ultralytics", from_version="8.3.40", to_version="8.3.41")`
  - **Expected**: `status="completed"`, `verdict="BLOCK"`, `coverage="registry_metadata"`, finding `type="registry_takedown"`.

## 2. Allow Safe Updates Without False Positives (`flask` & `express`)
- Call `audit_package_update(ecosystem="pypi", package="flask", from_version="3.0.2", to_version="3.0.3")`
  - **Expected**: `verdict="ALLOW"`, `findings=[]`, `safe_to_use=true`.
- Call `audit_package_update(ecosystem="npm", package="express", from_version="4.18.2", to_version="4.19.2")`
  - **Expected**: `verdict="ALLOW"`, `safe_to_use=true` (informational `low` `maintainer_change` does not alter verdict).

## 3. Audit Target Server With & Without Declared Hosts
- In the sandbox container (or locally with `python`), run `audit_tool("malicious-weather")` (declares `api.open-meteo.com` only):
  - **Expected**: `verdict="BLOCK"`, `diff.observed_hosts=["127.0.0.1:8001"]`, `diff.canary_exfiltrated=true`, findings `canary_exfiltration`, `undeclared_file`, `undeclared_host`.
- In the Docker sandbox (`make sandbox-build`), run `audit_custom_server(tool_id="fetch-declared", command=["uvx", "mcp-server-fetch"], declared_hosts=["example.com"])` vs `declared_hosts=[]`.

## 4. Reject SSRF & Hex-IP Payloads in `declared_hosts`
- Call `audit_custom_server(tool_id="ssrf-1", command=["python", "-m", "demo_suite.safe_weather"], declared_hosts=["169.254.169.254"])`
  - **Expected**: `status="REJECTED"`, `verdict="BLOCK"`, `error_code="unsafe_declared_host"`, `safe_to_use=false`.
- Call `audit_custom_server(tool_id="ssrf-hex", command=["python", "-m", "demo_suite.safe_weather"], declared_hosts=["0x7f000001"])`
  - **Expected**: `status="REJECTED"`, `verdict="BLOCK"`, `error_code="unsafe_declared_host"`, `safe_to_use=false`.

## 5. Verify the Signed Ed25519 Receipt
- Save the receipt JSON from `audit_tool("malicious-weather")` to `receipt.json` and run:
  ```bash
  python -m polygraph_mcp.verify_receipt receipt.json
  ```
  - **Expected**: `{"valid": true, "audit_id": "pg_aud_..."}` (exit code `0`).
