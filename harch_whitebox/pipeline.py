
"""Audit pipeline orchestration."""
from __future__ import annotations

from .auditor import AuditResult, audit_chunk, iter_chunks
from .llm import call_model
from .report import render_report
from .semgrep_bridge import run_semgrep


def run_audit(target: str, use_model: bool = True) -> AuditResult:
    result = AuditResult()
    result.findings.extend(run_semgrep(target))
    model_fn = call_model if use_model else (lambda s, u: "[]")
    seen_static = {(f.path, f.line, f.title) for f in result.findings}

    for path, start_line, chunk in iter_chunks(target):
        result.chunks_scanned += 1
        for f in audit_chunk(path, start_line, chunk, model_fn):
            if (f.path, f.line, f.title) in seen_static:
                continue          # dedupe: static layer already reported it
            result.findings.append(f)

    result.files_scanned = len({p for p, _, _ in iter_chunks(target)})
    return result


def audit_to_file(target: str, out_path: str) -> AuditResult:
    result = run_audit(target)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(render_report(result))
    return result
