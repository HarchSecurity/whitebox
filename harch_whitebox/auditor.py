
"""Model-driven audit of source chunks."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

AUDIT_SYSTEM = (
    "You are harch-whitebox, the code-audit specialist of Harch Security. "
    "Audit the given code chunk for security weaknesses. Return STRICT JSON: "
    '[{"path": str, "line": int, "title": str, "cwe": "CWE-123", '
    '"severity": "critical|high|medium|low|info", "explanation": str, '
    '"fix": str}] — return [] when the chunk is clean. Do not invent '
    "line numbers; quote the vulnerable line in the explanation."
)

CHUNK_LINES = 80
CODE_EXTENSIONS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs"}


@dataclass
class Finding:
    source: str
    path: str
    line: int
    title: str
    cwe: str = ""
    severity: str = "info"
    explanation: str = ""
    fix: str = ""


def iter_chunks(target: str) -> tuple[str, int, str]:
    """Yield (path, start_line, chunk_text) for code files."""
    import os

    for root, _dirs, files in os.walk(target):
        for name in files:
            if os.path.splitext(name)[1] not in CODE_EXTENSIONS:
                continue
            path = os.path.join(root, name)
            try:
                lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for i in range(0, len(lines), CHUNK_LINES):
                yield path, i + 1, "\n".join(lines[i:i + CHUNK_LINES])


def stub_reason(chunk: str) -> list[dict]:
    """Offline heuristic layer so CI exercises the pipeline end-to-end."""
    hits = []
    patterns = [
        (r"eval\s*\(", "Dynamic eval", "CWE-95"),
        (r"pickle\.loads\(", "Unsafe deserialization", "CWE-502"),
        (r"md5\s*\(", "Weak hash", "CWE-327"),
        (r"shell\s*=\s*True", "Shell execution", "CWE-78"),
    ]
    for pattern, title, cwe in patterns:
        if re.search(pattern, chunk):
            hits.append({"title": title, "cwe": cwe, "severity": "high",
                         "explanation": f"heuristic match: {pattern}",
                         "fix": "see OWASP guidance", "line": 0})
    return hits


def audit_chunk(path: str, start_line: int, chunk: str, model_fn) -> list[Finding]:
    raw = model_fn(AUDIT_SYSTEM, f"FILE: {path} START-LINE: {start_line}\n```\n{chunk}\n```")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = stub_reason(chunk)
    out = []
    for d in data if isinstance(data, list) else []:
        out.append(Finding(
            source="model", path=path,
            line=int(d.get("line", 0)) or start_line,
            title=str(d.get("title", "finding")),
            cwe=str(d.get("cwe", "")), severity=str(d.get("severity", "info")),
            explanation=str(d.get("explanation", "")), fix=str(d.get("fix", "")),
        ))
    return out


@dataclass
class AuditResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    chunks_scanned: int = 0
