
"""Tests for the offline static-analysis rules corpus."""
from harch_whitebox.rules import scan_chunk


def test_hardcoded_credential():
    hits = scan_chunk("password = 'hunter2secret'")
    assert any(h["cwe"] == "CWE-798" for h in hits)


def test_env_var_credential_not_flagged():
    hits = scan_chunk("password = os.getenv('PASSWORD', 'changeme')  # from os.getenv")
    assert not any(h["title"] == "Hardcoded credential" for h in hits)


def test_private_key():
    hits = scan_chunk("-----BEGIN RSA PRIVATE KEY-----")
    assert any(h["severity"] == "critical" for h in hits)


def test_jwt_none_alg():
    hits = scan_chunk("jwt.decode(tok, algorithms=['none'])")
    assert any(h["cwe"] == "CWE-347" for h in hits)


def test_yaml_load_variants():
    assert any(h["cwe"] == "CWE-502" for h in scan_chunk("yaml.load(f)"))
    assert not any(h["cwe"] == "CWE-502" for h in
                   scan_chunk("yaml.load(f, Loader=yaml.SafeLoader)"))


def test_sql_string_building():
    hits = scan_chunk("cur.execute('SELECT * FROM t WHERE id=' + x)")
    assert any(h["cwe"] == "CWE-89" for h in hits)


def test_sql_params_suppressed():
    hits = scan_chunk("cur.execute('SELECT * FROM t WHERE id=%s', params=(x,))")
    assert not any(h["cwe"] == "CWE-89" for h in hits)


def test_line_numbers_counted():
    chunk = "a = 1\nb = 2\npickle.loads(x)\n"
    hits = scan_chunk(chunk)
    assert any(h["line"] == 3 for h in hits)


def test_tls_off():
    hits = scan_chunk("requests.get(u, verify=False)")
    assert any(h["cwe"] == "CWE-295" for h in hits)


def test_http_localhost_suppressed():
    hits = scan_chunk("requests.get('http://localhost:8080/health')")
    assert not any(h["cwe"] == "CWE-319" for h in hits)


def test_xss_safe_filter():
    assert any(h["cwe"] == "CWE-79" for h in scan_chunk("{{ bio | safe }}"))
    assert not any(h["cwe"] == "CWE-79" for h in scan_chunk("{{ bio | escape }}"))


def test_clean_chunk_no_hits():
    assert scan_chunk("def add(a, b):\n    return a + b\n") == []
