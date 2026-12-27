
"""Static-analysis rule corpus for the offline audit layer.

Each rule couples a regex family to a CWE and a severity, with optional
context suppressions so audits stay precise. The corpus intentionally
mirrors the pr-guard rule set (single source of truth for Harch's
detection philosophy) while adding whitebox-specific data-flow patterns.
"""
from __future__ import annotations

import re

# (pattern, title, cwe, severity, suppress_when_matched)
RULES: list[tuple[str, str, str, str, str]] = [
    # ------------------------------------------------------------- secrets
    (r"\b(password|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*[\'\"][^\'\"]{8,}",
     "Hardcoded credential", "CWE-798", "high", r"os\.getenv|environ|secrets\."),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
     "Private key material", "CWE-798", "critical", ""),

    # ------------------------------------------------------- unsafe execution
    (r"\beval\s*\(", "Dynamic eval", "CWE-95", "high",
     r"ast\.literal_eval"),
    (r"\bexec\s*\(", "Dynamic exec", "CWE-95", "high", r"executor"),
    (r"\bos\.system\s*\(|\bpopen\s*\(", "Shell execution", "CWE-78", "high", ""),
    (r"subprocess\.\w+\([^)]*shell\s*=\s*True", "shell=True invocation",
     "CWE-78", "medium", r"shlex\.quote"),
    (r"__import__\s*\(", "Dynamic import", "CWE-470", "medium", ""),

    # --------------------------------------------------- deserialization
    (r"pickle\.loads?\s*\(|\bcPickle\.loads?\s*\(",
     "Unsafe deserialization (pickle)", "CWE-502", "high", ""),
    (r"yaml\.load\s*\((?![^)]*Loader)", "yaml.load without SafeLoader",
     "CWE-502", "high", r"SafeLoader|FullLoader"),
    (r"marshal\.loads?\s*\(", "Unsafe deserialization (marshal)",
     "CWE-502", "high", ""),

    # --------------------------------------------------------- cryptography
    (r"\b(md5|sha1)\s*\(", "Weak hash", "CWE-327", "medium",
     r"benchmark|legacy|compat"),
    (r"MODE_ECB|\bDES\b", "Weak cipher mode", "CWE-327", "high", ""),
    (r"\brandom\.\w+\s*\(", "Non-cryptographic RNG", "CWE-338", "low",
     r"test|seed|notebook"),
    (r"jwt\.(encode|decode)\s*\([^)]*(algorithm[s]?\s*=\s*\[?\s*[\'\"]none|verify\s*=\s*False)",
     "JWT with 'none' algorithm or no verification", "CWE-347", "critical", ""),

    # ------------------------------------------------------------ network
    (r"verify\s*=\s*False", "TLS verification disabled", "CWE-295", "high", ""),
    (r"requests\.\w+\s*\(\s*[\'\"]http:", "Plaintext HTTP", "CWE-319",
     "medium", r"localhost|127\.0\.0\.1"),

    # --------------------------------------------------------------- SQL
    (r"execute\w*\s*\(\s*f?[\'\"][^\'\"]*[\'\"]\s*[%+]|execute\w*\s*\(\s*f[\'\"]",
     "SQL string building", "CWE-89", "high", r"params|parameter|executemany"),

    # --------------------------------------------------------------- XSS
    (r"\|\s*safe\b|\.innerHTML\s*=|document\.write\s*\(",
     "Unescaped rendering (XSS)", "CWE-79", "medium", r"escape|sanitiz"),

    # ------------------------------------------------------- file handling
    (r"open\([^)]*request\.|open\([^)]*user_",
     "User-controlled path opened", "CWE-22", "high", r"resolve|basename|allowlist"),
    (r"tempfile\.mktemp\s*\(", "Insecure temp file", "CWE-377", "medium", ""),
    (r"os\.chmod\s*\([^)]*0o77", "World-writable permissions", "CWE-732",
     "medium", ""),

    # ------------------------------------------------------------- XML
    (r"xml\.etree|fromstring\(|ET\.parse\(", "XXE-capable XML parsing",
     "CWE-611", "medium", r"defusedxml"),
]

_COMPILED = [(re.compile(p), t, c, s, re.compile(sup) if sup else None)
             for p, t, c, s, sup in RULES]

# Taint-style rules: a user-controlled *source* flows into a dangerous
# *sink* through the same variable, across lines within a chunk. This is
# the whitebox-specific data-flow layer single-line regexes cannot express.
# (source_re with group(1) = variable, sink_re, title, cwe, severity,
#  sink_line_suppress)
TAINT_RULES: list[tuple[str, str, str, str, str, str]] = [
    (r"(\w+)\s*=\s*request\.(?:args|GET|form|cookies|values)(?:\.get)?\s*\(",
     r"execute\w*\s*\(\s*[^)\n]*\b{var}\b",
     "User input into SQL query (taint flow)", "CWE-89", "critical",
     r"%s|\?|params\s*=|parameter"),
    (r"(\w+)\s*=\s*request\.(?:args|GET|form|json)(?:\.get)?\s*\(",
     r"open\s*\([^)\n]*\b{var}\b",
     "User-controlled file path (taint flow)", "CWE-22", "high",
     r"basename|resolve|allowlist|allowlisted"),
    (r"(\w+)\s*=\s*request\.(?:args|GET|json|data)(?:\.get)?\s*\(",
     r"requests\.\w+\s*\(\s*[^)\n]*\b{var}\b",
     "User-controlled request target (SSRF taint flow)", "CWE-918", "high",
     r"allowlist|allowlisted|validate"),
    (r"(\w+)\s*=\s*request\.(?:args|GET|form)(?:\.get)?\s*\(",
     r"subprocess\.\w+\s*\([^)\n]*\b{var}\b",
     "User input into subprocess (taint flow)", "CWE-78", "critical",
     r"shlex\.quote|allowlist"),
]


_ASSIGN_RE = re.compile(r"^(\w+)\s*=\s*(.+)$", re.M)
_MAX_HOPS = 4  # bound transitive assignment propagation


def scan_taint(chunk: str) -> list[dict]:
    """Find source->sink flows through shared variables within a chunk.

    Taint propagates through assignments: if `uid` is user-controlled and
    `q = '...' + uid`, then `q` is tainted too and `execute(q)` is a
    finding (two-hop flow). Suppressions (parameterization, allowlists)
    are honored anywhere between source and sink, matching how developers
    actually sanitize.
    """
    out = []
    for src, sink, title, cwe, severity, sup in TAINT_RULES:
        for m in re.finditer(src, chunk):
            tainted = {m.group(1)}
            # propagate taint through assignments (bounded)
            for _ in range(_MAX_HOPS):
                grown = False
                for am in _ASSIGN_RE.finditer(chunk, m.end()):
                    if am.group(1) in tainted:
                        continue
                    if any(re.search(rf"\b{re.escape(t)}\b", am.group(2))
                           for t in tainted):
                        tainted.add(am.group(1))
                        grown = True
                if not grown:
                    break
            region_start = m.end()
            for var in sorted(tainted):
                sink_re = re.compile(
                    sink.format(var=re.escape(var)))
                s = sink_re.search(chunk, region_start)
                if not s:
                    continue
                region = chunk[m.start():s.end()]
                if sup and re.search(sup, region):
                    continue  # sanitized between source and sink
                sink_line = chunk[:s.start()].count("\n") + 1
                out.append({"title": title, "cwe": cwe, "severity": severity,
                            "explanation": f"'{var}' (from request input) "
                                           f"reaches: {s.group(0)[:80]!r}",
                            "fix": f"see {cwe} guidance", "line": sink_line})
                break  # one finding per source match
    return out


def scan_chunk(chunk: str) -> list[dict]:
    """Return findings for a code chunk (offline static layer)."""
    out = []
    for pattern, title, cwe, severity, sup in _COMPILED:
        m = pattern.search(chunk)
        if m and not (sup and sup.search(chunk)):
            line_no = chunk[:m.start()].count("\n") + 1
            out.append({"title": title, "cwe": cwe, "severity": severity,
                        "explanation": f"static match near: "
                                       f"{m.group(0)[:80]!r}",
                        "fix": f"see {cwe} guidance", "line": line_no})
    return out + scan_taint(chunk)
