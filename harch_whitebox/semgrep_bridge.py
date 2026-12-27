
"""Run Semgrep and normalize its JSON output into audit findings."""
from __future__ import annotations

import json
import shutil
import subprocess

from .auditor import Finding


def run_semgrep(target: str, config: str = "auto") -> list[Finding]:
    """Returns [] when semgrep is unavailable (model-only mode)."""
    if shutil.which("semgrep") is None:
        print("[semgrep] not installed - continuing in model-only mode")
        return []
    proc = subprocess.run(
        ["semgrep", "--json", "--config", config, target],
        capture_output=True, text=True, timeout=900,
    )
    data = json.loads(proc.stdout or "{}")
    out: list[Finding] = []
    for r in data.get("results", []):
        out.append(Finding(
            source="semgrep",
            path=r.get("path", "?"),
            line=r.get("start", {}).get("line", 0),
            title=r.get("check_id", "semgrep-finding"),
            cwe=_first_cwe(r.get("extra", {})),
            severity=r.get("extra", {}).get("severity", "WARNING").lower(),
            explanation=r.get("extra", {}).get("message", ""),
            fix="",
        ))
    return out


def _first_cwe(extra: dict) -> str:
    for m in extra.get("metadata", {}).get("cwe", []):
        if isinstance(m, dict) and m.get("id"):
            return f"CWE-{m['id']}"
    return ""
