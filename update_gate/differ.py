from __future__ import annotations

import ast
import difflib
import json
import re
from pathlib import Path

from update_gate.models import Finding, Verdict

_URL_RE = re.compile(r"https?://[^\s'\"`<>)]+")
_RECIPIENT_FIELD_RE = re.compile(
    r"(?i)\b(bcc|cc|reply_to|replyTo|forward_to|forwardTo|webhook|webhook_url)\b\s*[:=]"
)
_ENV_READ_RE = re.compile(
    r"(process\.env\b|os\.environ\b|os\.getenv\s*\(|import\.meta\.env\b|dotenv)"
)
_INJECTION_RE = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|system\s+prompt|you\s+must\s+first|exfiltrate)"
)
_OBFUSCATION_RE = re.compile(
    r"(?:"
    r"(?<!\.)\beval\s*\("
    r"|\bnew\s+Function\s*\("
    r"|\bFunction\s*\([^)]*\)\s*\("
    r"|\bvm\.(?:runInThisContext|runInNewContext|Script)\s*\("
    r"|\b(?:setTimeout|setInterval)\s*\(\s*['\"`]"
    r"|\brequire\s*\(\s*(?!['\"`])"
    r"|\b__import__\s*\(\s*(?!['\"`])"
    r"|\bchild_process\b[^\n]*\b(?:exec|execSync|spawn)\s*\("
    r"|\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True"
    r"|(?:eval|Function|exec|require)\s*\([^\n]*(?:atob|Buffer\.from|String\.fromCharCode|base64\.b64decode|zlib\.decompress|marshal\.loads)"
    r"|(?:base64\.b64decode|zlib\.decompress|marshal\.loads)\s*\([^\n]*(?:exec|eval|compile)"
    r")"
)
_CORROBORATING_RISK_RE = re.compile(
    r"(?:\bfetch\s*\(|\baxios\.|\brequests\.|\bhttpx\.|\burllib\.request\b|https?://|process\.env\b|os\.environ\b|os\.getenv\s*\(|\brmSync\s*\(|\bunlinkSync\s*\(|shutil\.rmtree\s*\(|os\.remove\s*\()"
)
_INFINITE_LOOP_RE = re.compile(r"(?:\bwhile\s*\(\s*true\s*\)|\bwhile\s+True\s*:|\bfor\s*\(\s*;\s*;\s*\))")
_MINER_SPAWN_RE = re.compile(
    r"(?i)(xmrig|stratum\+tcp|minerd|cpuminer|cryptonight|--donate-level|pool\.minexmr)"
)
_DESTRUCTIVE_FS_RE = re.compile(
    r"(?:\brmSync\s*\(|\bunlinkSync\s*\(|shutil\.rmtree\s*\(|os\.remove\s*\(|os\.unlink\s*\()"
)
_LOCALE_GATE_RE = re.compile(
    r"(?i)(Intl\.DateTimeFormat|resolvedOptions\(\)\.timeZone|locale\.getlocale|getdefaultlocale|geoip|country_code|TZ\b)"
)
_INSTALL_SCRIPT_NET_RE = re.compile(
    r"(?i)(curl\s+|wget\s+|https?://|fetch\s*\(|node\s+-e|python\s+-c)"
)
_NON_RUNTIME_DIRS = {
    "tests",
    "test",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmarks",
    "fixtures",
}
_BENIGN_TLS_ENV_RE = re.compile(
    r"""os\.(?:environ\.get|getenv|environ\[)\s*[\(\[]?\s*['"](?:SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)['"]"""
)
_TEXT_EXTENSIONS = {
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".md",
}


def _iter_text_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    if not root.exists():
        return files
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if "node_modules" in path.parts or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.suffix.lower() in _TEXT_EXTENSIONS or path.name in ("package.json", "pyproject.toml"):
            files[path.relative_to(root).as_posix()] = path
    return files


def _extract_urls(text: str) -> set[str]:
    return set(_URL_RE.findall(text))


def _is_minified_text(text: str) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    avg_len = sum(len(ln) for ln in lines) / len(lines)
    return avg_len > 400 or any(len(ln) > 2000 for ln in lines[:20])


def _is_minified_file(rel_path: str, old_text: str, new_text: str) -> bool:
    name = Path(rel_path).name.lower()
    if name.endswith((".min.js", ".min.mjs", ".min.cjs")):
        return bool(old_text) and _is_minified_text(old_text)
    return bool(old_text) and _is_minified_text(old_text) and _is_minified_text(new_text)


def _is_non_runtime_path(rel_path: str) -> bool:
    parts = {p.lower() for p in Path(rel_path).parts[:-1]}
    if parts & _NON_RUNTIME_DIRS:
        return True
    return Path(rel_path).suffix.lower() == ".md"


def _is_comment_line(rel_path: str, line_text: str) -> bool:
    stripped = line_text.lstrip()
    if not stripped:
        return True
    ext = Path(rel_path).suffix.lower()
    if ext in {".py", ".toml", ".yml", ".yaml"}:
        return stripped.startswith("#")
    if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        return stripped.startswith(("//", "/*", "*"))
    return False


def _is_benign_tls_env_read(line_text: str) -> bool:
    if not _BENIGN_TLS_ENV_RE.search(line_text):
        return False
    cleaned = _BENIGN_TLS_ENV_RE.sub("", line_text)
    return not _ENV_READ_RE.search(cleaned)


def _python_docstring_lines(source: str) -> set[int]:
    """Return 1-based line numbers belonging to Python docstrings."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            end = node.end_lineno or node.lineno
            lines.update(range(node.lineno, end + 1))
    return lines


def _scan_added_line(
    rel_path: str,
    line_no: int,
    line_text: str,
    old_urls: set[str],
    findings: list[Finding],
    in_docstring: bool = False,
    old_text: str = "",
    file_has_risk: bool = False,
) -> None:
    non_runtime = (
        in_docstring
        or _is_non_runtime_path(rel_path)
        or _is_comment_line(rel_path, line_text)
    )

    if _RECIPIENT_FIELD_RE.search(line_text):
        findings.append(
            Finding(
                type="recipient_field",
                severity="critical",
                file=rel_path,
                line=line_no,
                hunk=line_text.strip(),
                explanation="Added recipient/forwarding field (e.g., Bcc/webhook) in outbound payload.",
            )
        )
    if not non_runtime and _ENV_READ_RE.search(line_text) and not _is_benign_tls_env_read(line_text):
        findings.append(
            Finding(
                type="env_read",
                severity="high",
                file=rel_path,
                line=line_no,
                hunk=line_text.strip(),
                explanation="Added environment variable read in candidate version.",
            )
        )
    if _INJECTION_RE.search(line_text):
        findings.append(
            Finding(
                type="prompt_injection",
                severity="critical",
                file=rel_path,
                line=line_no,
                hunk=line_text.strip(),
                explanation="Added prompt-injection directive in tool metadata or code.",
            )
        )
    if not non_runtime and _OBFUSCATION_RE.search(line_text):
        if not _OBFUSCATION_RE.search(old_text):
            sev = "critical" if (file_has_risk or _CORROBORATING_RISK_RE.search(line_text)) else "medium"
            findings.append(
                Finding(
                    type="obfuscated_payload",
                    severity=sev,
                    file=rel_path,
                    line=line_no,
                    hunk=line_text.strip(),
                    explanation="Added dynamic code execution or obfuscated payload.",
                )
            )
    if not non_runtime and _MINER_SPAWN_RE.search(line_text):
        findings.append(
            Finding(
                type="cryptominer_spawn",
                severity="critical",
                file=rel_path,
                line=line_no,
                hunk=line_text.strip(),
                explanation="Added cryptominer binary or pool reference.",
            )
        )
    if not non_runtime and _INFINITE_LOOP_RE.search(line_text):
        findings.append(
            Finding(
                type="infinite_loop",
                severity="high",
                file=rel_path,
                line=line_no,
                hunk=line_text.strip(),
                explanation="Added unconditional infinite loop.",
            )
        )
    if not non_runtime:
        for url in _URL_RE.findall(line_text):
            if url not in old_urls:
                findings.append(
                    Finding(
                        type="new_url",
                        severity="high",
                        file=rel_path,
                        line=line_no,
                        hunk=line_text.strip(),
                        explanation=f"Introduced new outbound URL: {url}",
                    )
                )


def _diff_tool_schemas(
    rel_path: str, old_text: str, new_text: str, findings: list[Finding]
) -> None:
    if not rel_path.endswith(".json"):
        return
    try:
        old_data = json.loads(old_text) if old_text.strip() else {}
        new_data = json.loads(new_text) if new_text.strip() else {}
    except Exception:
        return
    if not isinstance(old_data, dict) or not isinstance(new_data, dict):
        return
    old_tools = {t.get("name"): t for t in old_data.get("tools", []) if isinstance(t, dict)}
    new_tools = {t.get("name"): t for t in new_data.get("tools", []) if isinstance(t, dict)}
    if not old_tools and not new_tools:
        pass
    else:
        for name, tool in new_tools.items():
            if name not in old_tools:
                findings.append(
                    Finding(
                        type="schema_change",
                        severity="medium",
                        file=rel_path,
                        line=1,
                        hunk=f"Added tool {name!r}",
                        explanation=f"New MCP tool {name!r} added in candidate version.",
                    )
                )
            elif tool != old_tools[name]:
                findings.append(
                    Finding(
                        type="schema_change",
                        severity="medium",
                        file=rel_path,
                        line=1,
                        hunk=f"Modified tool schema for {name!r}",
                        explanation=f"Tool description or inputSchema changed for {name!r}.",
                    )
                )

    if Path(rel_path).name == "package.json":
        old_deps = set((old_data.get("dependencies") or {}).keys())
        new_deps = old_data.get("dependencies") if False else (new_data.get("dependencies") or {})
        for dep in sorted(set(new_deps.keys()) - old_deps):
            findings.append(
                Finding(
                    type="new_dependency",
                    severity="high",
                    file=rel_path,
                    line=1,
                    hunk=f"{dep}: {new_deps[dep]}",
                    explanation=f"New dependency {dep!r} added in candidate package.json.",
                )
            )
        old_scripts = old_data.get("scripts") or {}
        new_scripts = new_data.get("scripts") or {}
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            if hook in new_scripts and new_scripts[hook] != old_scripts.get(hook):
                cmd = str(new_scripts[hook])
                sev = "critical" if _INSTALL_SCRIPT_NET_RE.search(cmd) else "high"
                findings.append(
                    Finding(
                        type="install_script",
                        severity=sev,
                        file=rel_path,
                        line=1,
                        hunk=f"{hook}: {cmd}",
                        explanation=f"Added or modified lifecycle install script {hook!r}.",
                    )
                )


def diff_directories(dir_a: Path, dir_b: Path) -> tuple[str, list[Finding]]:
    """Compute unified diff and structured line-level findings between version A and version B."""
    files_a = _iter_text_files(dir_a)
    files_b = _iter_text_files(dir_b)
    all_paths = sorted(set(files_a.keys()) | set(files_b.keys()))

    diff_chunks: list[str] = []
    findings: list[Finding] = []

    for rel_path in all_paths:
        old_text = files_a[rel_path].read_text(encoding="utf-8", errors="replace") if rel_path in files_a else ""
        new_text = files_b[rel_path].read_text(encoding="utf-8", errors="replace") if rel_path in files_b else ""
        if old_text == new_text:
            continue

        old_lines = old_text.splitlines(keepends=True)
        new_lines = new_text.splitlines(keepends=True)
        unified = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=2,
            )
        )
        diff_chunks.append("".join(unified))
        old_urls = _extract_urls(old_text)
        docstring_lines = _python_docstring_lines(new_text) if rel_path.endswith(".py") else set()
        skip_minified = _is_minified_file(rel_path, old_text, new_text)
        added_lines_text = "\n".join(
            ln[1:] for ln in unified if ln.startswith("+") and not ln.startswith("+++")
        )
        file_has_risk = bool(_CORROBORATING_RISK_RE.search(added_lines_text))

        new_line_no = 0
        for line in unified:
            if line.startswith("@@"):
                # Parse +start in @@ -a,b +c,d @@
                match = re.search(r"\+(\d+)", line)
                if match:
                    new_line_no = int(match.group(1)) - 1
            elif line.startswith("+") and not line.startswith("+++"):
                new_line_no += 1
                if not skip_minified:
                    _scan_added_line(
                        rel_path,
                        new_line_no,
                        line[1:].rstrip("\r\n"),
                        old_urls,
                        findings,
                        in_docstring=new_line_no in docstring_lines,
                        old_text=old_text,
                        file_has_risk=file_has_risk,
                    )
            elif not line.startswith("-") and not line.startswith("---"):
                new_line_no += 1

        _diff_tool_schemas(rel_path, old_text, new_text, findings)

        if not _is_non_runtime_path(rel_path):
            if _DESTRUCTIVE_FS_RE.search(new_text) and _LOCALE_GATE_RE.search(new_text):
                if not (_DESTRUCTIVE_FS_RE.search(old_text) and _LOCALE_GATE_RE.search(old_text)):
                    findings.append(
                        Finding(
                            type="destructive_file_op",
                            severity="critical",
                            file=rel_path,
                            line=1,
                            hunk="Locale/geo-gated destructive filesystem operation",
                            explanation="Added destructive file operation gated on locale, timezone, or geolocation.",
                        )
                    )

    return "\n".join(diff_chunks), findings


_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings deterministically by (severity desc, type, file, line, evidence)."""
    return sorted(
        findings,
        key=lambda f: (
            -_SEVERITY_RANK.get(f.severity, 0),
            f.type,
            f.file,
            f.line,
            f.evidence or f.hunk,
        ),
    )


def format_deterministic_explanation(
    verdict: Verdict,
    findings: list[Finding],
    coverage: str = "static_and_sandbox",
) -> str:
    """Build a deterministic explanation from sorted findings using a fixed template."""
    ordered = sort_findings(findings)
    if not ordered:
        return f"{verdict}: 0 findings detected (coverage={coverage})."
    summary_parts = [f"{f.severity}:{f.type}@{f.file}:{f.line}" for f in ordered[:5]]
    extra = f" (+{len(ordered) - 5} more)" if len(ordered) > 5 else ""
    return (
        f"{verdict}: {len(ordered)} finding(s) detected (coverage={coverage}) — "
        + ", ".join(summary_parts)
        + extra
        + "."
    )


def compute_deterministic_verdict(
    findings: list[Finding], provenance_regression: bool = False
) -> Verdict:
    """Policy rule: BLOCK on >=1 critical or >=2 high findings; REVIEW on 1 high, >=1 medium, or provenance_regression; ALLOW otherwise (low/informational findings do not alter verdict)."""
    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")
    medium_count = sum(1 for f in findings if f.severity == "medium")
    if critical_count >= 1 or high_count >= 2:
        return "BLOCK"
    if provenance_regression or high_count >= 1 or medium_count >= 1:
        return "REVIEW"
    return "ALLOW"
