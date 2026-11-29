"""Tests of the web interface's server and JSON API (sca/web, docs/WEB_API.md).

A real server is started on a free port in a thread and called with urllib. Nothing here
contacts the network: the AI provider points at a closed local port (127.0.0.1:9), the key
checks are replaced by fakes, and the AI auditor is a fake class. Fake keys are put
together from pieces, so the file itself holds no credential-shaped string.
"""
import hashlib
import io
import json
import sys
import threading
import time
import types
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from sca.web.server import make_server
from sca.web.state import AppState

ROOT = Path(__file__).resolve().parent.parent
VULN = ROOT / "samples" / "vulnerable_app"
FAST = {"use_bandit": False, "use_semgrep": False, "use_gitleaks": False, "use_ml": False,
        "use_llm": False}
GOOGLE_KEY = "AIza" + "Sy" + "B" * 20 + "c1d2e3f4g5h6i"          # 39 characters
GITHUB_TOKEN = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"
INDEX = ('<!doctype html><html><head><meta charset="UTF-8" />\n'
         '<meta name="sca-token" content="" />\n<title>t</title></head>'
         '<body><div id="root"></div><script type="module" src="./assets/app.js"></script>'
         '</body></html>')


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """An isolated data folder, learned-rules folder and settings file."""
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SCA_LEARNED_DIR", str(tmp_path / "learned"))
    monkeypatch.setenv("SCA_ENV_FILE", str(tmp_path / "env"))
    for name in ("SCA_HOSTED", "SCA_SCAN_ROOT", "SCA_PUBLIC_HOST", "SCA_LLM_PROVIDER",
                 "SCA_LLM_BASE_URL", "SCA_LLM_MODEL", "SCA_LLM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.fixture()
def static(tmp_path):
    folder = tmp_path / "static"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_bytes(INDEX.encode("utf-8"))
    (folder / "assets" / "app.js").write_bytes(b"console.log(1);\n")
    (folder / "assets" / "app.css").write_bytes(b"body{}\n")
    (folder / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>",
                                        encoding="utf-8")
    return folder


class Client:
    def __init__(self, server):
        self.server = server
        self.base = "http://127.0.0.1:%d" % server.port
        self.token = server.state.token

    def call(self, method, path, body=None, *, raw=None, token=True, headers=None,
             expect=200):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None
                                            else None)
        sent = {"Content-Type": "application/octet-stream" if raw is not None
                else "application/json"}
        if token:
            sent["X-SCA-Token"] = self.token if token is True else token
        sent.update(headers or {})
        request = urllib.request.Request(self.base + path, data=data, method=method,
                                         headers=sent)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                status, got, payload = response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            status, got, payload = error.code, error.headers, error.read()
        kind = got.get("Content-Type", "")
        value = json.loads(payload) if "json" in kind and payload else payload
        if expect is not None:
            assert status == expect, (status, value)
        self.headers = got
        return value

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, {} if body is None else body, **kw)

    def wait(self, job, timeout=300):
        deadline = time.time() + timeout
        while time.time() < deadline:
            state = self.get("/api/jobs/%s" % job)
            if state["state"] != "running":
                return state
            time.sleep(0.1)
        raise AssertionError("job %s did not finish" % job)

    def scan(self, target=VULN, **extra):
        job = self.post("/api/scans", {"target": str(target), "options": dict(FAST),
                                       **extra})["job"]
        state = self.wait(job)
        assert state["state"] == "done", state
        return state["result"]["sid"], state


@pytest.fixture()
def start(home, static):
    servers = []

    def run(hosted=False, static_dir=static):
        server = make_server("127.0.0.1", 0, AppState(hosted=hosted, local_view=True),
                             static=static_dir)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return Client(server)
    yield run
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def client(start):
    return start()


def keyed_project(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config.js").write_text(
        'const MAPS_KEY = "%s";\nconst GH = "%s";\n'
        'const DB = "https://demo-project-123.firebaseio.com";\n'
        'fetch("https://demo-project-123.firebaseio.com/users.json");\n'
        % (GOOGLE_KEY, GITHUB_TOKEN), encoding="utf-8")
    return folder


def source_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app.py", "import os\nos.system(input())\n")
    return buffer.getvalue()


# ------------------------------------------------------------------ security
def test_token_host_and_origin_are_checked(client):
    assert client.get("/api/meta", token=False, expect=403)["error"]["code"] == "forbidden"
    client.get("/api/meta", token="wrong", expect=403)
    client.get("/api/meta", headers={"Host": "evil.example:%d" % client.server.port},
               expect=403)
    client.get("/api/meta", headers={"Origin": "http://evil.example"}, expect=403)
    client.get("/api/meta", headers={"Origin": "null"}, expect=403)
    client.get("/api/meta", headers={"Origin": client.base})
    client.get("/api/meta", headers={"Host": "localhost:%d" % client.server.port})
    # the documentation images and the health check need no token; the Host check stays
    image = client.get("/api/images/dashboard.png", token=False)
    assert image[:8] == b"\x89PNG\r\n\x1a\n"
    assert client.headers["Content-Type"] == "image/png"
    client.get("/api/images/..%2Fpipeline.png", token=False, expect=403)
    client.get("/api/images/missing.png", token=False, expect=404)
    client.get("/api/images/dashboard.png", token=False,
               headers={"Host": "evil.example"}, expect=403)
    assert client.get("/api/health", token=False) == {"ok": True}
    client.get("/api/nothing-here", expect=404)
    client.call("DELETE", "/api/meta", expect=405)
    client.call("OPTIONS", "/api/meta", token=False, expect=403)


def test_static_files_index_token_and_headers(client):
    page = client.get("/", token=False).decode("utf-8")
    assert '<meta name="sca-token" content="%s" />' % client.token in page
    assert page.count("sca-token") == 1
    headers = client.headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert client.get("/assets/app.js", token=False) == b"console.log(1);\n"
    assert client.headers["Content-Type"].startswith("text/javascript")
    client.get("/assets/app.css", token=False)
    assert client.headers["Content-Type"].startswith("text/css")
    client.get("/favicon.svg", token=False)
    assert client.headers["Content-Type"] == "image/svg+xml"
    assert b"sca-token" in client.get("/some/page", token=False)        # SPA fallback
    client.get("/missing.js", token=False, expect=404)
    client.get("/../sca/web/server.py", token=False, expect=404)
    client.get("/%2e%2e/%2e%2e/README.md", token=False, expect=404)
    client.get("/api/meta")
    assert client.headers["Cache-Control"] == "no-store"
    assert client.headers["Content-Security-Policy"].startswith("default-src 'self'")


def test_unbuilt_front_end_gets_a_note(start, tmp_path):
    empty = tmp_path / "empty-static"
    empty.mkdir()
    client = start(static_dir=empty)
    assert b"has not been built" in client.get("/", token=False)


def test_body_limits_and_bad_json(client):
    client.call("POST", "/api/detect", raw=b"{not json", expect=400)
    client.call("POST", "/api/detect", raw=b"[1, 2]", expect=400)
    import http.client
    connection = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=30)
    connection.putrequest("POST", "/api/detect")
    connection.putheader("X-SCA-Token", client.token)
    connection.putheader("Content-Type", "application/json")
    connection.putheader("Content-Length", str((4 << 20) + 1))
    connection.endheaders()                    # the body is never sent: refused at once
    response = connection.getresponse()
    assert response.status == 413
    assert json.loads(response.read())["error"]["code"] == "bad_request"
    connection.close()


# ------------------------------------------------------------------ meta, options, target
def test_meta_options_guide(client):
    meta = client.get("/api/meta")
    for key in ("rules", "learning", "history", "ai", "key_checks", "runtime",
                "native_dialogs", "server_paths", "uploads"):
        assert key in meta["features"]
    assert meta["hosted"] is False and meta["features"]["rules"] is True
    assert meta["rules"]["total"] >= meta["rules"]["enabled"] > 0
    assert meta["facts"]["languages"] == len(meta["languages"])
    assert any(s["id"] == "vulnerable" for s in meta["samples"])
    options = client.get("/api/scan-options")
    keys = [o["key"] for o in options]
    assert {"use_rules", "use_bandit", "strict", "exclude_dirs", "llm_max", "save_scan"} <= set(keys)
    rules = next(o for o in options if o["key"] == "use_rules")
    assert rules["label"][0] == "Pattern rules" and rules["type"] == "bool"
    limit = next(o for o in options if o["key"] == "llm_max")
    assert (limit["min"], limit["max"], limit["default"]) == (5, 200, 30)
    pages = client.get("/api/guide")
    assert pages[0]["id"] == "quick-start" and any(p["kind"] == "document" for p in pages)
    for page in ("quick-start", "settings", "rules", "flutter", "diagrams", "cli", "references"):
        assert client.get("/api/guide/%s?lang=ar" % page)["markdown"]
    document = next(p for p in pages if p["kind"] == "document")
    assert client.get("/api/guide/%s" % document["id"])["markdown"]
    client.get("/api/guide/nothing", expect=404)
    assert "AR" in client.get("/api/i18n/ar")


def test_detect(client, tmp_path):
    found = client.post("/api/detect", {"path": str(VULN)})
    assert found["exists"] and found["kind"] == "folder"
    assert {s["id"] for s in found["stack"]["stacks"]} & {"php", "python"}
    assert found["previous"] is None
    missing = client.post("/api/detect", {"path": str(tmp_path / "nothing")})
    assert missing["kind"] == "missing" and missing["exists"] is False
    split = tmp_path / "split"
    split.mkdir()
    for name in ("base.apk", "split_config.arm64_v8a.apk"):
        (split / name).write_bytes(source_zip())
    assert client.post("/api/detect", {"path": str(split)})["split_apks"][0] == "base.apk"
    client.post("/api/detect", {}, expect=400)


def test_upload(client):
    data = source_zip()
    first = client.call("POST", "/api/upload?name=my%20project.zip", raw=data)
    assert Path(first["path"]).is_file() and first["set"] is None
    assert Path(first["path"]).name.endswith("-my_project.zip")
    again = client.call("POST", "/api/upload?name=other.zip", raw=data)
    assert again["path"] == first["path"]                         # stored once per content
    client.call("POST", "/api/upload?name=notes.txt", raw=b"hello", expect=400)
    client.call("POST", "/api/upload?name=app.apk", raw=b"not a zip", expect=400)
    client.call("POST", "/api/upload?name=empty.zip", raw=b"", expect=400)
    base = client.call("POST", "/api/upload?name=base.apk&set=abc123", raw=data)
    part = client.call("POST", "/api/upload?name=split_config.en.apk&set=abc123", raw=data)
    assert base["path"] == part["path"] and Path(base["path"]).is_dir()
    assert part["files"] == ["base.apk", "split_config.en.apk"]
    client.call("POST", "/api/upload?name=x.zip&set=abc123", raw=data, expect=400)
    client.call("POST", "/api/upload?name=x.apk&set=../up", raw=data, expect=400)
    found = client.post("/api/detect", {"path": base["path"]})
    assert found["split_apks"] == ["base.apk", "split_config.en.apk"]


# ------------------------------------------------------------------ scans
def test_scan_results_review_files_reports_history(client):
    client.post("/api/scans", {"target": "", "options": FAST}, expect=400)
    client.post("/api/scans", {"target": str(VULN), "options": {"nope": True}}, expect=400)
    client.post("/api/scans", {"target": str(VULN), "options": {"use_rules": "yes"}},
                expect=400)
    client.post("/api/scans", {"target": str(VULN / "missing")}, expect=400)
    sid, job = client.scan(lang="en")
    assert sid == "h1" and job["kind"] == "scan" and job["progress"] == 1.0
    kinds = {e["kind"] for e in job["events"]}
    assert {"step", "result"} <= kinds
    step = next(e for e in job["events"] if e.get("template") == "%d files, %d lines: %s")
    assert step["args"][0] > 0 and "text_ar" in step
    later = client.get("/api/jobs/%s?after=%d" % (client.post(
        "/api/scans", {"target": str(VULN), "options": FAST, "save": False})["job"], 10 ** 6))
    assert later["events"] == []

    summary = client.get("/api/scans/%s" % sid)
    assert summary["sid"] == sid and summary["saved"] is True
    assert summary["total"] > 10 and summary["counts"]["critical"] >= 1
    assert sum(summary["status"].values()) == summary["total"]
    assert summary["is_app"] is False and "has_inventory" in summary
    assert summary["owasp"] and summary["owasp"][0]["id"].startswith("A")
    assert summary["top_files"][0]["count"] >= summary["top_files"][-1]["count"]
    assert summary["steps"] and summary["step_log"][0]["template"]

    findings = client.get("/api/scans/%s/findings" % sid)["findings"]
    assert findings[0]["n"] == 0 and findings[0]["fingerprint"]
    assert all("kb_name" in f and "location_kind" in f for f in findings)
    index = next(f["n"] for f in findings if f["file"] == "index.php")
    detail = client.get("/api/scans/%s/findings/%d" % (sid, index))
    assert detail["cwe_info"]["name"] and detail["cwe_info"]["references"]
    code = detail["code"]
    assert code["file"] == "index.php" and code["start"] <= detail["line"]
    assert code["highlight"][0] == detail["line"]
    assert code["lines"][detail["line"] - code["start"]]
    client.get("/api/scans/%s/findings/99999" % sid, expect=404)
    client.get("/api/scans/m77", expect=404)

    before = client.get("/api/scans/%s" % sid)
    reviewed = client.post("/api/scans/%s/findings/%d/review" % (sid, index), {"verdict": "fp"})
    assert reviewed["finding"]["status"] == "dismissed"
    assert reviewed["finding"]["user_verdict"] == "false_positive"
    assert reviewed["status"]["dismissed"] == before["status"]["dismissed"] + 1
    assert reviewed["score"] >= before["score"]
    tp = client.post("/api/scans/%s/findings/%d/review" % (sid, index), {"verdict": "tp"})
    assert tp["finding"]["status"] == "open" and tp["finding"]["confidence"] >= 0.97
    cleared = client.post("/api/scans/%s/findings/%d/review" % (sid, index),
                          {"verdict": "clear"})
    assert cleared["finding"]["user_verdict"] == ""
    client.post("/api/scans/%s/findings/%d/review" % (sid, index), {"verdict": "x"}, expect=400)

    files = client.get("/api/scans/%s/files" % sid)["files"]
    php = next(f for f in files if f["path"] == "index.php")
    assert php["lines"] > 5 and php["findings"] >= 1
    content = client.get("/api/scans/%s/files/content?path=index.php&start=2&end=4" % sid)
    assert content["start"] == 2 and len(content["lines"]) == 3 and content["language"] == "php"
    assert content["total"] == php["lines"]
    whole = client.get("/api/scans/%s/files/content?path=index.php&download=1" % sid)
    assert whole.decode("utf-8").startswith("<?php")
    assert 'filename="index.php"' in client.headers["Content-Disposition"]
    client.get("/api/scans/%s/files/content?path=../etc/passwd" % sid, expect=404)
    client.get("/api/scans/%s/app" % sid)

    html = client.get("/api/scans/%s/report/html" % sid)
    assert b"<html" in html[:200].lower()
    assert "attachment" in client.headers["Content-Disposition"]
    report = client.get("/api/scans/%s/report/json" % sid)
    assert report["tool"] == "Secure Code Analyzer" and report["findings"]
    sarif = client.get("/api/scans/%s/report/sarif" % sid)
    assert sarif["version"] == "2.1.0"
    client.get("/api/scans/%s/report/docx" % sid, expect=404)

    history = client.get("/api/history")
    assert history["total"] == 1 and history["items"][0]["sid"] == sid
    assert history["items"][0]["counts"]["critical"] >= 1
    assert client.get("/api/history?search=nothing-like-this")["total"] == 0
    points = client.get("/api/history/scores?target=%s" % urllib.request.quote(
        history["items"][0]["target"]))["points"]
    assert len(points) == 1
    # a saved scan that is not in memory is loaded from the history
    client.server.state.results.drop_saved(1)
    assert client.get("/api/scans/h1")["total"] == summary["total"]
    assert client.post("/api/detect", {"path": str(VULN)})["previous"]["sid"] == "h1"
    client.call("DELETE", "/api/history/1")
    assert client.get("/api/history")["total"] == 0
    client.get("/api/scans/h1", expect=404)


def test_scan_job_can_be_cancelled(client, monkeypatch):
    import sca.pipeline
    from sca.pipeline import Message

    def slow_scan(target, options, progress, storage):
        for index in range(600):
            progress(Message("file", "%s: file %d of %d - %s", "Pattern rules", index, 600,
                             "a.py"), index / 600)
            time.sleep(0.01)
        raise AssertionError("not cancelled")
    monkeypatch.setattr(sca.pipeline, "run_scan", slow_scan)
    job = client.post("/api/scans", {"target": str(VULN), "options": FAST})["job"]
    deadline = time.time() + 10                  # wait until the scan has actually started
    while time.time() < deadline:
        if any(e["kind"] == "file" for e in client.get("/api/jobs/%s" % job)["events"]):
            break
        time.sleep(0.02)
    assert client.post("/api/jobs/%s/cancel" % job)["ok"] is True
    state = client.wait(job)
    assert state["state"] == "cancelled"
    files = [e for e in state["events"] if e["kind"] == "file"]
    assert len(files) == 1                       # file events replace each other
    assert files[0]["template"] == "%s: file %d of %d - %s"
    client.post("/api/jobs/j999/cancel", expect=404)


# ------------------------------------------------------------------ rules and learning
def test_rules(client):
    meta = client.get("/api/rules/meta")
    assert "python" in meta["languages"] and meta["template"].startswith("#")
    assert {f["key"] for f in meta["fields"]} >= {"pattern", "exclude", "examples_safe"}
    listed = client.get("/api/rules?origin=builtin&language=python")
    assert listed["rules"] and all(r["origin"] == "builtin" for r in listed["rules"])
    assert listed["summary"]["total"] == listed["total"]
    client.get("/api/rules?state=sometimes", expect=400)
    shipped = listed["rules"][0]["id"]
    rule = client.get("/api/rules/%s" % shipped)
    assert rule["pattern"] and rule["file"].startswith("sca/rules/")
    client.get("/api/rules/NO-SUCH-RULE", expect=404)

    tried = client.post("/api/rules/try", {"pattern": r"\beval\(", "code": "x = 1\neval(y)\n"})
    assert tried["lines"] == [2] and tried["error"] == ""
    assert client.post("/api/rules/try", {"pattern": "(", "code": "a"})["error"]
    client.post("/api/rules/try", {"pattern": "", "code": ""}, expect=400)

    draft = {"id": "MY-WEB-001", "title": "Eval of request data", "languages": ["python"],
             "cwe": "95", "severity": "high", "confidence": 0.7, "pattern": r"\beval\s*\(",
             "examples_vulnerable": ["eval(request.args['x'])"],
             "examples_safe": ["evaluate(x)"]}
    check = client.post("/api/rules/check", {"rule": draft})
    assert check["passed"] is True and isinstance(check["checks"], list)
    bad = client.post("/api/rules/check", {"rule": {**draft, "cwe": "nope"}})
    assert bad["passed"] is False and not bad["checks"][0]["passed"]
    created = client.post("/api/rules", draft)
    assert created["id"] == "MY-WEB-001" and created["origin"] == "custom"
    assert created["cwe"] == "CWE-95"
    client.post("/api/rules", draft, expect=400)                      # the id exists
    updated = client.call("PUT", "/api/rules/MY-WEB-001", {"title": "Eval of input"})
    assert updated["title"] == "Eval of input"
    off = client.post("/api/rules/state", {"ids": ["MY-WEB-001"], "enabled": False})
    assert off["changed"] == 1 and client.get("/api/rules/MY-WEB-001")["enabled"] is False
    assert client.post("/api/rules/MY-WEB-001/exclusions/remove",
                       {"pattern": "x"})["removed"] is False
    exported = client.get("/api/rules/export?origin=custom").decode("utf-8")
    assert "MY-WEB-001" in exported
    assert "sca-custom-rules.yaml" in client.headers["Content-Disposition"]
    client.call("DELETE", "/api/rules/MY-WEB-001")
    client.get("/api/rules/MY-WEB-001", expect=404)
    imported = client.post("/api/rules/import", {"yaml": exported})
    assert imported["added"] == ["MY-WEB-001"] and imported["problems"] == []
    assert client.post("/api/rules/import", {"yaml": "- [broken"})["problems"]
    client.call("DELETE", "/api/rules/%s" % shipped, expect=400)    # shipped: disable only

    edited = client.call("PUT", "/api/rules/%s" % shipped, {"confidence": 0.31})
    assert edited["edited"] is True and edited["shipped"]
    reset = client.post("/api/rules/%s/reset" % shipped)
    assert reset["reset"] is True and reset["rule"]["edited"] is False

    sid, _ = client.scan(save=False)
    assert sid.startswith("m")
    matches = client.post("/api/rules/try-project", {"sid": sid, "rule": {
        "languages": ["any"], "pattern": "SELECT"}})
    assert matches["count"] >= 1 and matches["matches"][0]["file"]
    assert matches["error"] == ""
    client.post("/api/rules/try-project", {"sid": "m999", "rule": {"pattern": "x"}},
                expect=404)


def test_learning(client):
    learning = client.get("/api/learning")
    assert learning["pending"] == [] and isinstance(learning["coverage"], dict)
    assert "python" in learning["coverage"] and learning["metrics"]["learned"] == 0
    client.post("/api/learning/nothing/approve", expect=404)
    client.post("/api/learning/nothing/reject", expect=404)
    client.call("DELETE", "/api/learning/learned/NOTHING", expect=404)
    client.post("/api/learning/bootstrap", {"languages": ["cobol"]}, expect=400)


# ------------------------------------------------------------------ AI
def test_ai_config_without_network(client, home):
    closed = "http://127.0.0.1:9"
    config = client.call("PUT", "/api/ai/config", {"preset": "ollama", "base_url": closed,
                                                   "model": "tiny", "save": False})
    assert config["config"]["base_url"] == closed and config["config"]["session_only"]
    assert config["local"] is True
    shown = client.get("/api/ai/config")
    assert shown["config"]["model"] == "tiny" and shown["status"]["ok"] is False
    assert "ollama" in shown["presets"]
    assert client.post("/api/ai/check", {})["ok"] is False
    assert client.get("/api/ai/models")["models"] == []
    saved = client.call("PUT", "/api/ai/config", {"preset": "openai", "base_url": closed,
                                                  "model": "m", "api_key": "test-key",
                                                  "save": True})
    assert saved["saved_to"] and saved["config"]["has_key"] is True
    text = (home / "env").read_text(encoding="utf-8")
    assert "SCA_LLM_PROVIDER=openai" in text and "SCA_LLM_BASE_URL=%s" % closed in text
    assert "test-key" not in json.dumps(client.get("/api/ai/config?check=0"))
    client.call("PUT", "/api/ai/config", {"preset": "nope"}, expect=400)
    client.call("PUT", "/api/ai/config", {"preset": "ollama", "base_url": "file:///x"},
                expect=400)
    assert client.get("/api/meta")["ai"]["label"].startswith("openai/")


class FakeSession:
    created = []

    def __init__(self, client, result, files, storage, permissions=None, lang="en"):
        self.result, self.files, self.permissions, self.lang = result, files, permissions, lang
        self.transcript = []
        FakeSession.created.append(self)

    def run(self, message, on_event=None, max_steps=12, cancelled=None):
        self.transcript.append({"role": "user", "text": message})
        on_event("say", {"text": "Looking at the findings"})
        on_event("tool", {"tool": "list_findings", "args": {"severity": "critical"},
                          "result": {"count": len(self.result.findings)}, "ok": True})
        answer = "%d findings, lang %s" % (len(self.result.findings), self.lang)
        self.transcript.append({"role": "assistant", "text": answer})
        return {"answer": answer, "changes": {"verdicts": [], "findings": [],
                                              "candidates": [], "activated": []}}


def test_audit_with_a_fake_session(client, monkeypatch):
    import sca.ai
    monkeypatch.delattr(sca.ai, "agent", raising=False)
    monkeypatch.setitem(sys.modules, "sca.ai.agent", None)
    sid, _ = client.scan(save=False)
    missing = client.post("/api/ai/audit", {"sid": sid, "message": "hi"}, expect=501)
    assert missing["error"]["code"] == "unavailable"

    fake = types.ModuleType("sca.ai.agent")
    fake.AuditSession, fake.MAX_STEPS = FakeSession, 40
    monkeypatch.setitem(sys.modules, "sca.ai.agent", fake)
    monkeypatch.setattr(sca.ai, "agent", fake, raising=False)
    client.call("PUT", "/api/ai/config", {"preset": "ollama", "base_url": "http://127.0.0.1:9",
                                          "model": "tiny", "save": False})
    started = client.post("/api/ai/audit", {"sid": sid, "message": "Review the critical ones",
                                            "permissions": {"verdicts": True}, "lang": "ar",
                                            "max_steps": 5})
    state = client.wait(started["job"])
    assert state["state"] == "done", state
    assert state["result"]["session"] == started["session"]
    assert state["result"]["answer"].endswith("lang ar")
    kinds = [e["kind"] for e in state["events"]]
    assert "say" in kinds and "tool" in kinds
    tool = next(e for e in state["events"] if e["kind"] == "tool")
    assert tool["data"]["tool"] == "list_findings" and tool["data"]["ok"] is True
    session = FakeSession.created[-1]
    assert session.permissions == {"verdicts": True} and session.files
    again = client.post("/api/ai/audit", {"session": started["session"], "message": "More"})
    assert client.wait(again["job"])["state"] == "done"
    assert len(FakeSession.created) == 1 or FakeSession.created[-1] is session
    transcript = client.get("/api/ai/audit/%s" % started["session"])
    assert transcript["sid"] == sid and len(transcript["transcript"]) == 4
    client.get("/api/ai/audit/a999", expect=404)
    client.post("/api/ai/audit", {"sid": sid, "message": ""}, expect=400)
    client.post("/api/ai/audit", {"sid": "m999", "message": "x"}, expect=404)


# ------------------------------------------------------------------ key checks
def test_key_inventory_and_key_tests(client, tmp_path, monkeypatch):
    from sca import firebase_check, google_key_check, token_check
    calls = []

    def fake_google(key, services):
        calls.append(("google", key, tuple(services)))
        return {"key_sha256": hashlib.sha256(key.encode()).hexdigest(),
                "results": [{"service": "Google Geocoding API", "service_id": "geocoding",
                             "outcome": "request_denied", "reason": "API key not valid.",
                             "response_body": "echo %s" % key}]}

    def fake_token(value, provider):
        calls.append(("token", value, provider))
        return {"key_sha256": hashlib.sha256(value.encode()).hexdigest(), "service": "GitHub",
                "outcome": "authentication_rejected", "response_body": value}

    def fake_firebase(kind, target, path="", **kw):
        calls.append(("firebase", kind, target))
        return {"operation": kind, "outcome": "anonymous_operation_denied", "http_status": 401}

    def fake_pages(*args, **kw):
        raise AssertionError("no storage bucket here")

    monkeypatch.setattr(google_key_check, "check_google_services", fake_google)
    monkeypatch.setattr(token_check, "check_token", fake_token)
    monkeypatch.setattr(firebase_check, "check_firebase", fake_firebase)
    monkeypatch.setattr(firebase_check, "check_storage_pages", fake_pages)

    sid, _ = client.scan(keyed_project(tmp_path / "keyed"), save=False)
    assert client.get("/api/scans/%s" % sid)["has_inventory"] is True
    inventory = client.get("/api/scans/%s/inventory" % sid)
    text = json.dumps(inventory)
    assert GOOGLE_KEY in text and GITHUB_TOKEN in text      # explicitly local inventory
    keys = {k["provider"]: k for k in inventory["keys"]}
    assert keys["google"]["testable"] and keys["google"]["tests"][0] == "google"
    assert keys["google"]["masked"].startswith("AIza") and "*" in keys["google"]["masked"]
    assert keys["google"]["value"] == GOOGLE_KEY and keys["google"]["value_available"]
    from sca.web import views
    masked = views.inventory_view(client.server.state.results.get(sid).result)
    assert GOOGLE_KEY not in json.dumps(masked) and GITHUB_TOKEN not in json.dumps(masked)
    assert all(not key["value_available"] for key in masked["keys"])
    assert keys["github"]["tests"] == ["token"] and keys["github"]["locations"][0]["line"] == 2
    assert inventory["firebase"]["targets"][0]["kind"] == "rtdb"
    download = client.get("/api/scans/%s/inventory/download" % sid)
    assert GOOGLE_KEY in json.dumps(download)

    client.post("/api/scans/%s/keys/test" % sid, {}, expect=400)          # not authorized
    client.post("/api/scans/%s/keys/test" % sid, {"authorized": True, "keys": ["k99"]},
                expect=404)
    client.post("/api/scans/%s/keys/test" % sid, {"authorized": True,
                                                  "google_services": ["nope"]}, expect=400)
    job = client.post("/api/scans/%s/keys/test" % sid, {"authorized": True,
                                                        "google_services": ["geocoding"]})
    state = client.wait(job["job"])
    assert state["state"] == "done", state
    result = state["result"]
    assert GOOGLE_KEY not in json.dumps(state) and GITHUB_TOKEN not in json.dumps(state)
    statuses = {k["provider"]: k["status"] for k in result["keys"]}
    assert statuses == {"google": "invalid", "github": "invalid"}
    assert all(k["summary"] and k["masked"] for k in result["keys"])
    assert result["counts"]["attempted"] == 4  # two keys + two observed DB paths
    assert result["counts"]["succeeded"] == 0
    assert result["firebase"] and result["firebase"][0]["outcome"] == "anonymous_operation_denied"
    assert ("google", GOOGLE_KEY, ("geocoding",)) in calls          # the real value was used
    assert ("token", GITHUB_TOKEN, "github") in calls
    # the Firebase resource is a first-class result with a danger score (denied = protected)
    resource = result["resources"][0]
    assert resource["status"] == "invalid" and resource["authenticated"] is True
    assert resource["assessment"]["danger"] < 5 and resource["service"] == "Firebase"
    assert resource["details"]["outcome"] == "anonymous_operation_denied"   # full evidence kept
    # the result is remembered on the inventory, shown without re-testing
    again = client.get("/api/scans/%s/inventory" % sid)
    firebase_resource = again["resources"][0]
    assert firebase_resource["check"]["status"] == "invalid"
    assert firebase_resource["assessment"]["authenticated"] is True
    assert again["check_summary"] == result["counts"]

    google_id, token_id = keys["google"]["id"], keys["github"]["id"]
    single = client.post("/api/scans/%s/keys/google" % sid,
                         {"key_id": google_id, "services": ["geocoding"], "authorized": True})
    assert single["bound"] is True and single["status"] == "invalid"
    assert GOOGLE_KEY not in json.dumps(single)
    client.post("/api/scans/%s/keys/google" % sid, {"key_id": google_id}, expect=400)
    client.post("/api/scans/%s/keys/google" % sid, {"key_id": token_id, "authorized": True},
                expect=400)
    token = client.post("/api/scans/%s/keys/token" % sid,
                        {"key_id": token_id, "authorized": True})
    assert token["provider"] == "github" and token["status"] == "invalid"
    assert GITHUB_TOKEN not in json.dumps(token)
    client.post("/api/scans/%s/keys/token" % sid, {"token": "plain-password",
                                                   "authorized": True}, expect=400)
    firebase = client.post("/api/scans/%s/keys/firebase" % sid, {
        "target": {"kind": "rtdb", "target": "https://demo-project-123.firebaseio.com",
                   "path": ""}, "authorized": True})
    assert firebase["results"][0]["outcome"] == "anonymous_operation_denied"
    client.post("/api/scans/%s/keys/firebase" % sid, {"target": {"kind": "shell"},
                                                      "authorized": True}, expect=400)
    services = client.get("/api/key-check/services")
    assert "geocoding" in {s["id"] for s in services["google"]}


# ------------------------------------------------------------------ hosted mode
def test_hosted_mode(start, home, monkeypatch):
    client = start(hosted=True)
    meta = client.get("/api/meta")
    assert meta["hosted"] is True and "storage" not in meta
    for key in ("rules", "learning", "history", "ai", "key_checks", "runtime",
                "native_dialogs", "server_paths"):
        assert meta["features"][key] is False, key
    assert meta["features"]["uploads"] is True and meta["samples"] == []
    options = {o["key"]: o for o in client.get("/api/scan-options")}
    assert options["use_bandit"]["available"] is False and options["save_scan"]["default"] is False
    for method, path in (("GET", "/api/rules"), ("GET", "/api/history"),
                         ("GET", "/api/learning"), ("GET", "/api/ai/config"),
                         ("POST", "/api/browse"), ("GET", "/api/key-check/services"),
                         ("POST", "/api/runtime/restart-observer")):
        assert client.call(method, path, {} if method == "POST" else None,
                           expect=403)["error"]["code"] == "forbidden", path
    client.post("/api/detect", {"path": str(VULN)}, expect=403)        # no SCA_SCAN_ROOT
    client.post("/api/scans", {"target": str(VULN), "options": FAST}, expect=403)
    environment = client.get("/api/runtime/environment")
    assert environment["available"] is False

    upload = client.call("POST", "/api/upload?name=project.zip", raw=source_zip())
    assert upload["path"].startswith("upload:")
    assert client.post("/api/detect", {"path": upload["path"]})["exists"] is True
    job = client.post("/api/scans", {"target": upload["path"],
                                     "options": {**FAST, "use_feedback": True}})["job"]
    assert job.startswith("j") and len(job) > 8                      # not guessable
    state = client.wait(job)
    assert state["state"] == "done", state
    sid = state["result"]["sid"]
    assert sid.startswith("m") and len(sid) > 8 and state["result"]["saved"] is False
    summary = client.get("/api/scans/%s" % sid)
    assert summary["saved"] is False and summary["total"] >= 1
    finding = client.get("/api/scans/%s/findings/0" % sid)
    assert finding["code"] is None or finding["code"]["source"] == "snapshot"
    client.post("/api/scans/%s/findings/0/review" % sid, {"verdict": "fp"}, expect=403)
    client.post("/api/scans/%s/keys/test" % sid, {"authorized": True}, expect=403)
    client.get("/api/scans/%s/report/json" % sid)
    client.get("/api/scans/h1", expect=404)
    client.post("/api/scans", {"target": upload["path"], "options": FAST}, expect=404)  # used
    client.call("POST", "/api/scans/%s/runtime/import" % sid, raw=b"{}", expect=400)

    from sca.ui import hosted
    second = client.call("POST", "/api/upload?name=again.zip", raw=source_zip())

    def broken(*args, **kwargs):
        raise RuntimeError("internal detail C:/secret/path")
    monkeypatch.setattr(hosted, "scan_uploads", broken)
    failed = client.wait(client.post("/api/scans", {"target": second["path"],
                                                    "options": FAST})["job"])
    assert failed["state"] == "failed" and failed["error"] == "The scan failed."

    root = home / "server-root"
    (root / "proj").mkdir(parents=True)
    (root / "proj" / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    monkeypatch.setenv("SCA_SCAN_ROOT", str(root))
    assert client.post("/api/detect", {"path": "proj"})["exists"] is True
    client.post("/api/detect", {"path": "../proj"}, expect=403)
    assert client.get("/api/meta")["features"]["server_paths"] is True



# ------------------------------------------------------------------ the command line
def test_cli_ui_starts_the_web_server(monkeypatch):
    import sca.web
    from sca.__main__ import build_parser, main
    args = build_parser().parse_args(["ui"])
    assert args.port is None and args.host is None and not args.classic
    seen = {}

    def fake_serve(host, port, open_browser=True):
        seen.update(host=host, port=port, open_browser=open_browser)
        return 0
    monkeypatch.setattr(sca.web, "serve", fake_serve)
    assert main(["ui", "--no-browser"]) == 0
    assert seen == {"host": "127.0.0.1", "port": 8765, "open_browser": False}
    assert main(["ui", "--port", "9001", "--host", "0.0.0.0"]) == 0
    assert seen == {"host": "0.0.0.0", "port": 9001, "open_browser": True}

    import subprocess
    commands = []
    monkeypatch.setattr(subprocess, "call", lambda cmd, cwd=None: commands.append(cmd) or 0)
    assert main(["ui", "--classic", "--no-browser"]) == 0
    assert commands[0][1:4] == ["-m", "streamlit", "run"] and "8501" in commands[0]


def test_every_key_gets_a_result_kept_with_the_saved_scan(client, tmp_path, monkeypatch):
    """The one-button test covers every key: a live check where the provider has a
    read-only one, an assessment otherwise; results, danger and damage stay in history."""
    from sca import keyrisk, token_check
    groq = "gsk" + "_" + "Q7wErTy9UiOp2AsDfGh4" * 2 + "Jk3LzXcV9bNm"            # 52 after gsk_
    calls = []

    def fake_live(value, provider, opener=None):
        calls.append(provider.id)
        return {"provider": provider.id, "service": provider.name, "status": "valid",
                "operation": provider.check.what, "response_excerpt": "echo " + value}

    monkeypatch.setattr(keyrisk, "live_check", fake_live)
    monkeypatch.setattr(token_check, "check_token", lambda value, provider: {
        "outcome": "authentication_rejected", "service": "GitHub"})
    folder = tmp_path / "ai"
    folder.mkdir()
    (folder / "client.js").write_text(
        'const GROQ = "%s";\nconst GH = "%s";\nconst password = "Winter-2024-pass";\n'
        % (groq, GITHUB_TOKEN), encoding="utf-8")
    sid, state = client.scan(folder, save=True)
    keys = client.get("/api/scans/%s/inventory" % sid)["keys"]
    by_provider = {k["assessment"]["provider"] or k["assessment"]["category"]: k for k in keys}
    assert {"groq", "github", "password"} <= set(by_provider)
    assert all(k["testable"] and k["assessment"]["danger"] > 0 and k["rules"] for k in keys)
    assert by_provider["groq"]["assessment"]["category"] == "ai"
    job = client.post("/api/scans/%s/keys/test" % sid, {"authorized": True, "firebase": False})
    assert len(job["keys"]) == len(keys)                        # every key, not only some
    done = client.wait(job["job"])
    assert done["state"] == "done" and done["result"]["saved"] is True
    results = {r["provider"] or r["assessment"]["category"]: r for r in done["result"]["keys"]}
    assert results["groq"]["status"] == "valid" and calls == ["groq"]
    assert results["groq"]["assessment"]["level"] == "critical"
    assert results["github"]["status"] == "invalid"
    assert results["password"]["status"] == "not_testable" and results["password"]["summary"]
    assert groq not in json.dumps(done)
    # after the server forgets the scan, the history still has the results
    scan_id = int(sid[1:])
    from sca.storage import Storage
    stored = Storage().load_scan(scan_id)
    assert {r["status"] for r in stored.key_checks.values()} >= {"valid", "invalid",
                                                                 "not_testable"}
    again = client.get("/api/scans/%s/inventory" % sid)["keys"]
    groq_key = next(k for k in again if k["assessment"]["provider"] == "groq")
    assert groq_key["check"]["status"] == "valid" and groq_key["assessment"]["danger"] >= 9
