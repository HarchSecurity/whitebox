
"""Tests for the taint-flow layer and audit exclusions."""
from harch_whitebox.auditor import iter_chunks
from harch_whitebox.rules import scan_chunk, scan_taint


def test_taint_sql_flow_detected():
    code = ("uid = request.args.get('id')\n"
            "q = 'SELECT * FROM users WHERE id=' + uid\n"
            "cur.execute(q)\n")
    hits = scan_taint(code)
    assert any(h["cwe"] == "CWE-89" and h["severity"] == "critical"
               for h in hits)
    assert any(h["line"] == 3 for h in hits)  # sink line, not source line


def test_taint_sql_parameterized_suppressed():
    code = ("uid = request.args.get('id')\n"
            "cur.execute('SELECT * FROM t WHERE id=%s', params=(uid,))\n")
    assert not any(h["cwe"] == "CWE-89" for h in scan_taint(code))


def test_taint_ssrf_flow_detected():
    code = ("url = request.args.get('next')\n"
            "resp = requests.get(url)\n")
    hits = scan_taint(code)
    assert any(h["cwe"] == "CWE-918" for h in hits)


def test_taint_ssrf_allowlist_suppressed():
    code = ("url = request.args.get('next')\n"
            "assert url in allowlist\n"
            "resp = requests.get(url)\n")
    assert not any(h["cwe"] == "CWE-918" for h in scan_taint(code))


def test_taint_path_traversal_flow_detected():
    code = ("name = request.args.get('f')\n"
            "data = open('/var/data/' + name).read()\n")
    hits = scan_taint(code)
    assert any(h["cwe"] == "CWE-22" for h in hits)


def test_taint_subprocess_flow_detected():
    code = ("cmd = request.form.get('cmd')\n"
            "subprocess.run(cmd, shell=True)\n")
    hits = scan_taint(code)
    assert any(h["cwe"] == "CWE-78" for h in hits)


def test_taint_no_flow_when_different_variable():
    # source var and sink var differ -> no taint finding
    code = ("uid = request.args.get('id')\n"
            "cur.execute('SELECT * FROM t WHERE name=%s', (safe,))\n")
    assert not any(h["cwe"] == "CWE-89" for h in scan_taint(code))


def test_taint_clean_code_no_hits():
    code = ("def add(a, b):\n    return a + b\n")
    assert scan_taint(code) == []


def test_scan_chunk_includes_taint_layer():
    # scan_chunk (used by the stub reasoner) layers taint on top of regex
    code = ("uid = request.args.get('id')\n"
            "q = 'SELECT * FROM users WHERE id=' + uid\n"
            "cur.execute(q)\n")
    hits = scan_chunk(code)
    assert any(h["cwe"] == "CWE-89" for h in hits)


def test_iter_chunks_skips_vendored_dirs(tmp_path):
    app = tmp_path / "src"
    app.mkdir()
    (app / "app.py").write_text("x = 1\n")
    nm = tmp_path / "node_modules" / "lib"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("var x = 1;\n")
    venv = tmp_path / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "site.py").write_text("y = 2\n")
    paths = [p for p, _, _ in iter_chunks(str(tmp_path))]
    assert paths == [str(app / "app.py")]


def test_iter_chunks_lines_and_extension_filter(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("\n".join(f"line{i}" for i in range(1, 101)))
    (tmp_path / "notes.txt").write_text("password = 'x'\n")
    chunks = list(iter_chunks(str(tmp_path)))
    assert len(chunks) == 2  # 100 lines / 80 per chunk
    assert chunks[0][1] == 1 and chunks[1][1] == 81
