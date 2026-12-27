
# harch-whitebox

> **White-box source code audit pipeline and specialist model**, derived from
> [HARCH-ZERO](https://github.com/HarchSecurity/model-zero).

`harch-whitebox` combines classic SAST signal (Semgrep plus a built-in regex
and taint-flow corpus) with the `harch-whitebox-v0.1` model: static findings
are deduplicated and enriched by the model, and every chunk of source without
a static finding still gets an LLM pass — the layers catch complementary bug
classes.

The offline layer has two engines: a regex rule corpus (18 rules with
context suppressions) and a **taint-flow engine** that tracks user input
(`request.args`/`form`/`json`/`cookies`) through assignments to dangerous
sinks — SQL execution, file paths, subprocess, outbound requests (SSRF) —
with sanitization honored anywhere between source and sink. Vendored
directories (`node_modules`, venvs, `.git`, `build`, ...) are skipped
entirely: their findings are not actionable.

## Pipeline

```text
target/ sources
   │
   ├─► semgrep --json ──► static findings ─┐
   │                                       ├─► dedupe & merge
   └─► chunking (per file / function) ──► model audit ─┘
                                           │
                                           ▼
                          audit-report.md (CWE, OWASP, severity, fix)
```

## Install

```bash
pip install -e .
# optional but recommended for the static layer:
pipx install semgrep
```

## Usage

```bash
harch-whitebox audit --target src/ --config configs/audit.example.yaml
# -> audit-report.md in the workspace directory
```

The audit works offline with a stub reasoner (static layer only + model
placeholder) so CI can exercise the full pipeline without a GPU.

## What the auditor looks for

- Injection classes (SQL/NoSQL/command/template) — CWE-89, 78…
- Path traversal and unsafe file handling — CWE-22
- Insecure deserialization — CWE-502
- XXE — CWE-611
- SSRF — CWE-918
- AuthN/AuthZ weaknesses, session handling — CWE-287, 639
- Cryptographic misuse — CWE-327
- Secrets and credentials in source — CWE-798

Findings map to OWASP Top 10 categories in the final report.

## Authorized use

Code audit is inherently defensive, but reports can be sensitive: handle
engagement artifacts confidentially. See the org
[SECURITY policy](https://github.com/HarchSecurity/.github/blob/main/SECURITY.md).
