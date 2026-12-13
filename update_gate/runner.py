from __future__ import annotations

import re
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from update_gate.differ import (
    compute_deterministic_verdict,
    diff_directories,
    format_deterministic_explanation,
    sort_findings,
)
from update_gate.fetcher import (
    WithdrawnVersionError,
    _safe_extract_tar,
    _safe_extract_zip,
    fetch_npm_versions,
    fetch_pypi_versions,
)
from update_gate.fixtures import build_postmark_replay_fixture, build_synthetic_mutations
from update_gate.judge import judge_with_groq
from update_gate.models import AuditRecord, AuditRequest, Finding, Verdict
from update_gate.sandbox_diff import compare_outbound_payloads, run_node_with_hook


@dataclass
class AuditEvaluation:
    raw_diff: str
    findings: list[Finding]
    deterministic_verdict: Verdict
    verdict: Verdict
    explanation: str
    payload_diff: dict[str, Any]


def evaluate_directories_sync(
    dir_a: Path,
    dir_b: Path,
    *,
    provenance_regression: bool = False,
    run_sandbox: bool = True,
) -> AuditEvaluation:
    """Synchronous deterministic Audit seam: diff directories, run Node hook, compute verdict."""
    raw_diff, static_findings = diff_directories(dir_a, dir_b)
    payload_diff: dict[str, Any] = {}
    runtime_findings: list[Finding] = []

    if (
        run_sandbox
        and dir_a != dir_b
        and (dir_a / "index.js").is_file()
        and (dir_b / "index.js").is_file()
    ):
        if shutil.which("node") is not None:
            logs_a = run_node_with_hook(dir_a / "index.js", dir_a)
            logs_b = run_node_with_hook(dir_b / "index.js", dir_b)
            payload_diff, runtime_findings = compare_outbound_payloads(logs_a, logs_b)
        else:
            payload_diff = {
                "sandbox_skipped": True,
                "reason": "node runtime unavailable; static diff only",
            }

    findings = static_findings + runtime_findings
    det_verdict = compute_deterministic_verdict(
        findings, provenance_regression=provenance_regression
    )
    return AuditEvaluation(
        raw_diff=raw_diff,
        findings=findings,
        deterministic_verdict=det_verdict,
        verdict=det_verdict,
        explanation=f"{det_verdict}: deterministic evaluation of {len(findings)} finding(s).",
        payload_diff=payload_diff,
    )


async def evaluate_directories(
    dir_a: Path,
    dir_b: Path,
    *,
    provenance_regression: bool = False,
    run_sandbox: bool = True,
    use_llm_judge: bool = True,
) -> AuditEvaluation:
    """Deep Audit seam: deterministic evaluation plus optional Groq judge escalation."""
    evaluation = evaluate_directories_sync(
        dir_a,
        dir_b,
        provenance_regression=provenance_regression,
        run_sandbox=run_sandbox,
    )
    if use_llm_judge:
        final_verdict, explanation = await judge_with_groq(
            evaluation.findings,
            payload_diff=evaluation.payload_diff,
            deterministic_verdict=evaluation.deterministic_verdict,
        )
        evaluation.verdict = final_verdict
        evaluation.explanation = explanation
    return evaluation


_NATIVE_OR_NET_DIFF_RE = re.compile(
    r"(?:\+\+\+\s+b/.*\.(?:c|cc|cpp|h|hpp|rs|go|node|so|pyd|gyp)\b|\+[^\n]*(?:\bfetch\s*\(|\bhttp\.request\s*\(|\bhttps\.request\s*\(|\baxios\.|\brequests\.|\bhttpx\.|\burllib\.request\b))"
)


def _has_unverified_risk_in_static_diff(findings: list[Finding], raw_diff: str) -> bool:
    if any(f.type in ("install_script", "new_url") for f in findings):
        return True
    return bool(_NATIVE_OR_NET_DIFF_RE.search(raw_diff))


def _resolve_local_path(raw_ref: str, dest: Path) -> Path | None:
    p = Path(raw_ref)
    if not p.exists():
        return None
    if p.is_dir():
        return p
    if p.is_file():
        dest.mkdir(parents=True, exist_ok=True)
        raw = p.read_bytes()
        lower = p.name.lower()
        if lower.endswith((".tar.gz", ".tgz")):
            _safe_extract_tar(raw, dest)
            return dest
        if lower.endswith(".zip"):
            _safe_extract_zip(raw, dest)
            return dest
    return None


async def run_audit_flow(
    req: AuditRequest,
    *,
    local_fixtures: dict[tuple[str, str, str, str], tuple[Path, Path]] | None = None,
) -> AuditRecord:
    """Resolve two package versions, run `evaluate_directories`, and build an AuditRecord."""
    key = (req.ecosystem, req.package, req.from_version, req.to_version)
    fixtures = local_fixtures or {}
    provenance_regression = False

    extra_findings: list[Finding] = []
    pending_signals: list[dict[str, str]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="ug_audit_") as tmp_dir:
            if key in fixtures:
                dir_a, dir_b = fixtures[key]
            elif req.package == "postmark-mcp-replay":
                dir_a, dir_b = build_postmark_replay_fixture()
            elif req.package in build_synthetic_mutations():
                dir_a, dir_b = build_synthetic_mutations()[req.package]
            elif req.ecosystem == "local":
                local_a = _resolve_local_path(req.from_version, Path(tmp_dir) / "local_a")
                local_b = _resolve_local_path(req.to_version, Path(tmp_dir) / "local_b")
                if local_a is None or local_b is None:
                    raise LookupError(f"Local directories or tarballs not found: {key}")
                dir_a, dir_b = local_a, local_b
            elif req.ecosystem == "npm":
                fetched = await fetch_npm_versions(
                    req.package, req.from_version, req.to_version, Path(tmp_dir)
                )
                dir_a, dir_b = fetched.dir_a, fetched.dir_b
                provenance_regression = fetched.provenance_regression
                pending_signals = list(fetched.registry_signals)
                if fetched.deprecated_reason:
                    extra_findings.append(
                        Finding(
                            type="version_yanked",
                            severity="high",
                            file="<registry>",
                            line=1,
                            evidence=fetched.deprecated_reason,
                            explanation=f"Target npm version is deprecated: {fetched.deprecated_reason}",
                        )
                    )
            elif req.ecosystem == "pypi":
                fetched = await fetch_pypi_versions(
                    req.package, req.from_version, req.to_version, Path(tmp_dir)
                )
                dir_a, dir_b = fetched.dir_a, fetched.dir_b
                provenance_regression = fetched.provenance_regression
                pending_signals = list(fetched.registry_signals)
                if fetched.yanked_reason:
                    extra_findings.append(
                        Finding(
                            type="version_yanked",
                            severity="high",
                            file="<registry>",
                            line=1,
                            evidence=fetched.yanked_reason,
                            explanation=f"Target PyPI version is yanked: {fetched.yanked_reason}",
                        )
                    )
            else:
                raise LookupError(f"Package versions not found: {key}")

            evaluation = await evaluate_directories(
                dir_a, dir_b, provenance_regression=provenance_regression
            )
            has_code_risk = any(
                f.type in ("install_script", "new_url", "new_dependency", "obfuscated_payload", "env_read")
                for f in evaluation.findings
            )
            for sig in pending_signals:
                sev = sig["severity"]
                if sig["type"] == "maintainer_change" and sig.get("new_publisher") == "true" and (
                    has_code_risk or provenance_regression
                ):
                    sev = "high"
                elif sig["type"] == "release_gap" and (has_code_risk or provenance_regression):
                    sev = "medium"
                extra_findings.append(
                    Finding(
                        type=sig["type"],
                        severity=sev,  # type: ignore[arg-type]
                        file="<registry>",
                        line=1,
                        evidence=sig["evidence"],
                        explanation=sig["explanation"],
                    )
                )
    except WithdrawnVersionError as exc:
        finding = Finding(
            type=exc.finding_type,
            severity="critical",
            file="<registry>",
            line=1,
            evidence=f"{req.ecosystem}:{req.package} {req.from_version} -> {req.to_version}",
            explanation=str(exc),
        )
        return AuditRecord(
            id=f"ug_{uuid.uuid4().hex[:10]}",
            ecosystem=req.ecosystem,
            package=req.package,
            from_version=req.from_version,
            to_version=req.to_version,
            status="completed",
            verdict="BLOCK",
            deterministic_verdict="BLOCK",
            confidence="high",
            coverage="registry_metadata",
            findings=[finding],
            raw_diff="",
            explanation=f"BLOCK: {exc}",
            provenance_regression=True,
            payload_diff={"takedown": True, "finding_type": exc.finding_type},
            safe_to_use=False,
        )
    except (httpx.TimeoutException, TimeoutError) as exc:
        return AuditRecord(
            id=f"ug_{uuid.uuid4().hex[:10]}",
            ecosystem=req.ecosystem,
            package=req.package,
            from_version=req.from_version,
            to_version=req.to_version,
            status="UNAUDITED",
            verdict="UNAUDITED",
            deterministic_verdict="UNAUDITED",
            confidence="none",
            coverage="none",
            findings=[],
            explanation=f"UNAUDITED (treat as not-safe): registry request timed out ({exc}).",
            error_code="registry_timeout",
            error_message=str(exc) or "Registry request timed out",
            safe_to_use=False,
        )
    except (httpx.HTTPError, LookupError, ValueError, OSError) as exc:
        err_code = "registry_unreachable" if isinstance(exc, httpx.HTTPError) else "audit_error"
        return AuditRecord(
            id=f"ug_{uuid.uuid4().hex[:10]}",
            ecosystem=req.ecosystem,
            package=req.package,
            from_version=req.from_version,
            to_version=req.to_version,
            status="UNAUDITED",
            verdict="UNAUDITED",
            deterministic_verdict="UNAUDITED",
            confidence="none",
            coverage="none",
            findings=[],
            explanation=f"UNAUDITED (treat as not-safe): {exc}",
            error_code=err_code,
            error_message=str(exc),
            safe_to_use=False,
        )

    all_findings = sort_findings(evaluation.findings + extra_findings)
    coverage = "static_only" if evaluation.payload_diff.get("sandbox_skipped") else "static_and_sandbox"
    if coverage == "static_only" and _has_unverified_risk_in_static_diff(all_findings, evaluation.raw_diff):
        if not any(f.type == "static_only_unverified" for f in all_findings):
            all_findings.append(
                Finding(
                    type="static_only_unverified",
                    severity="medium",
                    file="<sandbox>",
                    line=1,
                    evidence="sandbox_skipped=true with install/native/network signals in diff",
                    explanation="Runtime sandbox was skipped; package with install/native/network code cannot be ALLOWed without dynamic verification.",
                )
            )
            all_findings = sort_findings(all_findings)
    det_verdict = compute_deterministic_verdict(
        all_findings, provenance_regression=provenance_regression
    )
    final_verdict = evaluation.verdict
    if det_verdict == "BLOCK" or (det_verdict == "REVIEW" and final_verdict == "ALLOW"):
        final_verdict = det_verdict
    deterministic_explanation = format_deterministic_explanation(
        final_verdict, all_findings, coverage=coverage
    )
    advisory = evaluation.explanation if evaluation.explanation and not evaluation.explanation.startswith(f"{det_verdict}: deterministic") else None

    return AuditRecord(
        id=f"ug_{uuid.uuid4().hex[:10]}",
        ecosystem=req.ecosystem,
        package=req.package,
        from_version=req.from_version,
        to_version=req.to_version,
        status="completed",
        verdict=final_verdict,
        deterministic_verdict=det_verdict,
        confidence="high",
        coverage=coverage,
        findings=all_findings,
        raw_diff=evaluation.raw_diff,
        explanation=deterministic_explanation,
        advisory_summary=advisory,
        provenance_regression=provenance_regression,
        payload_diff=evaluation.payload_diff,
        safe_to_use=final_verdict == "ALLOW",
    )
