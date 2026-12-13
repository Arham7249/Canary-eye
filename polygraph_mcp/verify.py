"""One-command hackathon verification runner (`python -m polygraph_mcp.verify` / `make verify`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from polygraph_mcp.server import get_runtime_capabilities

_CHECKS: list[tuple[str, str, list[str], bool]] = [
    (
        "6 known-bad takedowns -> BLOCK",
        "tests/test_update_gate_corpus.py -k test_six_real_world_incidents_trigger_takedown_block",
        ["-m", "pytest", "-q", "tests/test_update_gate_corpus.py", "-k", "test_six_real_world_incidents_trigger_takedown_block"],
        True,
    ),
    (
        "Safe updates (flask/numpy/lodash/express/requests/httpx) -> ALLOW",
        "tests/test_update_gate_corpus.py -k benign",
        ["-m", "pytest", "-q", "tests/test_update_gate_corpus.py", "-k", "test_benign_and_regression_corpus_allows_with_zero_findings"],
        True,
    ),
    (
        "Malicious offline code corpus -> BLOCK/REVIEW",
        "tests/test_update_gate_corpus.py -k malicious",
        ["-m", "pytest", "-q", "tests/test_update_gate_corpus.py", "-k", "test_malicious_corpus_patterns_detected"],
        True,
    ),
    (
        "Host/DNS-rebinding/file rejections -> REJECTED",
        "tests/test_host_and_file_validation.py",
        ["-m", "pytest", "-q", "tests/test_host_and_file_validation.py"],
        True,
    ),
    (
        "audit_tool (valid, NOT_FOUND, UNAUDITED, cache/force_fresh)",
        "tests/test_audit_tool_registry.py",
        ["-m", "pytest", "-q", "tests/test_audit_tool_registry.py"],
        True,
    ),
    (
        "Behavioral server audits & Ed25519 receipt verification",
        "tests/test_behavioral_auditing.py + test_receipt_trust_anchor.py",
        ["-m", "pytest", "-q", "tests/test_behavioral_auditing.py", "tests/test_receipt_trust_anchor.py"],
        True,
    ),
    (
        "5x determinism (malicious fixture, takedown, server, REJECTED)",
        "tests/test_determinism.py",
        ["-m", "pytest", "-q", "tests/test_determinism.py"],
        True,
    ),
    (
        "Security invariants guard",
        "tests/test_security_invariants_guard.py",
        ["-m", "pytest", "-q", "tests/test_security_invariants_guard.py"],
        True,
    ),
    (
        "Real MCP servers (npx/uvx integration)",
        "tests/test_real_servers_integration.py",
        ["-m", "pytest", "-q", "tests/test_real_servers_integration.py"],
        False,
    ),
]


def main() -> int:
    env = dict(os.environ)
    env.setdefault("NO_PROXY", "127.0.0.1,localhost")
    env.setdefault("no_proxy", "127.0.0.1,localhost")

    runtimes = get_runtime_capabilities()
    rows: list[dict[str, str | int | bool]] = []
    any_failed = False

    for label, target, args, required in _CHECKS:
        proc = subprocess.run(
            [sys.executable, *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        summary_line = ""
        for line in reversed((proc.stdout or "").splitlines()):
            if line.strip():
                summary_line = line.strip()
                break
        if proc.returncode == 0:
            status = "SKIPPED" if ("skipped" in summary_line and "passed" not in summary_line) else "PASS"
        elif proc.returncode == 5 and not required:
            status = "SKIPPED"
        else:
            status = "FAIL" if required else "SKIPPED"
            if required:
                any_failed = True
        rows.append(
            {
                "check": label,
                "target": target,
                "status": status,
                "required": required,
                "details": summary_line or f"exit={proc.returncode}",
            }
        )

    table_lines = [
        "# CanaryEye Verification Report",
        "",
        f"Runtimes: `{json.dumps(runtimes)}`",
        "",
        "| Check | Status | Details |",
        "| --- | --- | --- |",
    ]
    for r in rows:
        table_lines.append(f"| {r['check']} | {r['status']} | {r['details']} |")

    report_md = "\n".join(table_lines) + "\n"
    print(report_md)

    out_dir = Path(".scratch")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "verify_report.md").write_text(report_md, encoding="utf-8")
    (out_dir / "verify_report.json").write_text(
        json.dumps({"runtimes": runtimes, "results": rows, "passed": not any_failed}, indent=2),
        encoding="utf-8",
    )
    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
