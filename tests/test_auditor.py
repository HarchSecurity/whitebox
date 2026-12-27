
import json

from harch_whitebox.auditor import AuditResult, Finding, audit_chunk, stub_reason
from harch_whitebox.report import render_report


def _model_fn(system, user):
    assert "harch-whitebox" in system
    return json.dumps([{"path": "a.py", "line": 3, "title": "SQL injection",
                        "cwe": "CWE-89", "severity": "high",
                        "explanation": "string concat into query",
                        "fix": "use parameterized queries"}])


def test_audit_chunk_parses_model_output():
    findings = audit_chunk("a.py", 1, "q = 'SELECT ' + user_input", _model_fn)
    assert findings[0].cwe == "CWE-89"
    assert findings[0].source == "model"


def test_audit_chunk_falls_back_on_bad_json():
    findings = audit_chunk("a.py", 1, "eval(user_input)", lambda s, u: "not json")
    assert any(f.cwe == "CWE-95" for f in findings)


def test_stub_reasoner_detects_pickle():
    hits = stub_reason("data = pickle.loads(blob)")
    assert any(h["cwe"] == "CWE-502" for h in hits)


def test_report_renders_owasp():
    r = AuditResult(findings=[Finding(source="model", path="a.py", line=1,
                                      title="SQLi", cwe="CWE-89", severity="high")])
    md = render_report(r)
    assert "A03 Injection" in md
    assert "SQLi" in md
