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
        return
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

        new_line_no = 0
        for line in unified:
            if line.startswith("@@"):
                # Parse +start in @@ -a,b +c,d @@
                match = re.search(r"\+(\d+)", line)
                if match:
                    new_line_no = int(match.group(1)) - 1
            elif line.startswith("+") and not line.startswith("+++"):
                new_line_no += 1
                _scan_added_line(
                    rel_path,
                    new_line_no,
                    line[1:].rstrip("\r\n"),
                    old_urls,
                    findings,
                    in_docstring=new_line_no in docstring_lines,
                )
            elif not line.startswith("-") and not line.startswith("---"):
                new_line_no += 1

        _diff_tool_schemas(rel_path, old_text, new_text, findings)

    return "\n".join(diff_chunks), findings


def compute_deterministic_verdict(
    findings: list[Finding], provenance_regression: bool = False
) -> Verdict:
    """Compute minimum deterministic verdict from findings."""
    if any(f.severity == "critical" for f in findings):
        return "BLOCK"
    if provenance_regression or any(f.severity in ("high", "medium") for f in findings):
        return "REVIEW"
    return "ALLOW"
