"""Tests for the AI auditor (sca/ai/agent.py).

No real AI service is contacted. The "model" is a small scripted server on 127.0.0.1 that
speaks the Ollama API and replies with the answers each test lists, so every step of a
session (tool calls, malformed replies, limits, permissions) is deterministic. The server
also records every request, which shows exactly what the model was sent.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sca.ai import agent
from sca.ai.agent import AuditSession, parse_reply
from sca.ai.llm import OllamaClient
from sca.engines import rules_engine
from sca.learn import loop, sandbox, store
from sca.models import Finding
from sca.pipeline import ScanOptions, run_scan, scan_project
from sca.storage import Storage
from sca.walker import mask_secret

ROOT = Path(__file__).resolve().parent.parent
VULN = ROOT / "samples" / "vulnerable_app"
OPTIONS = dict(save=False, use_ml=False, use_bandit=False, use_semgrep=False, use_gitleaks=False)
PARSE_STR = r"\bparse_str\s*\(\s*\$[\w\[\]'\"]+\s*\)"
GOOD_RULE = {
    "title": "parse_str without a result array overwrites variables",
    "languages": ["php"], "cwe": "CWE-621", "severity": "high",
    "pattern": PARSE_STR, "exclude": "", "ignore_case": False,
    "message": "parse_str with one argument writes the query string into local variables.",
    "fix": "Pass a result array: parse_str($query, $params).",
    "examples_vulnerable": ["parse_str($query);", "parse_str($_SERVER['QUERY_STRING']);",
                            "parse_str($body);"],
    "examples_safe": ["parse_str($query, $params);",
                      "parse_str($_SERVER['QUERY_STRING'], $out);", "parse_url($query);"],
    "evidence": {"file": "index.php", "line": 38},
}


# ====================================================================== the scripted model
class Model(BaseHTTPRequestHandler):
    """Replies with the next item of `script`: a dict (sent as JSON), a str (sent as it is,
    for malformed replies) or a callable(user prompt) returning one of those."""
    script = []
    default = {"answer": "done"}
    seen = []                  # (system, user) of every request

    def log_message(self, *args):
        pass

    def reply(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply({"models": [{"name": "m:1"}]})

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        system, user = (m["content"] for m in request["messages"])
        Model.seen.append((system, user))
        item = Model.script.pop(0) if Model.script else Model.default
        if callable(item):
            item = item(user)
        self.reply({"message": {"content": item if isinstance(item, str) else json.dumps(item)}})


def call(tool, thought="", **args):
    return {"thought": thought or "use %s" % tool, "tool": tool, "args": args}


@pytest.fixture()
def model():
    Model.script, Model.seen, Model.default = [], [], {"answer": "done"}
    server = HTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield OllamaClient("http://127.0.0.1:%d" % server.server_port, "m:1")
    server.shutdown()
    server.server_close()


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """An isolated data folder, learned-rules folder and settings file."""
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SCA_LEARNED_DIR", str(tmp_path / "learned"))
    monkeypatch.setenv("SCA_ENV_FILE", str(tmp_path / "env"))
    rules_engine.invalidate()
    return Storage()


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    """One static scan of the vulnerable sample, shared by the tests (they get copies)."""
    base = tmp_path_factory.mktemp("agent-scan")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SCA_DATA_DIR", str(base / "data"))
        mp.setenv("SCA_LEARNED_DIR", str(base / "learned"))
        mp.setenv("SCA_ENV_FILE", str(base / "env"))
        rules_engine.invalidate()
        result, files = scan_project(str(VULN), ScanOptions(**OPTIONS))
    rules_engine.invalidate()
    return result, files


def fresh(result):
    """A copy of the scan result that a session may change."""
    copy = type(result)(**{k: getattr(result, k) for k in result.__dataclass_fields__})
    copy.findings = [Finding.from_dict(f.to_dict()) for f in result.findings]
    copy.engines_used = list(result.engines_used)
    copy.engine_notes = dict(result.engine_notes)
    copy.app = json.loads(json.dumps(result.app))
    return copy


@pytest.fixture()
def vuln(scanned, home):
    return fresh(scanned[0]), loop.load_files(str(VULN))


def mini_project(tmp_path):
    """A small PHP project with one SQL injection: its score is not already 0."""
    project = tmp_path / "mini"
    project.mkdir()
    body = ["<?php", "// a small page"] + ["$v%d = %d;" % (i, i) for i in range(40)] + [
        "$result = mysqli_query($conn, \"SELECT * FROM products WHERE id = \" . $_GET['id']);",
        "parse_str($_SERVER['QUERY_STRING']);", "?>"]
    (project / "page.php").write_text("\n".join(body) + "\n", encoding="utf-8")
    result = run_scan(str(project), ScanOptions(**OPTIONS))
    return result, loop.load_files(str(project))


def tools_of(session):
    return [e["tool"] for e in session.transcript if e.get("kind") == "tool"]


def results_of(session):
    return [e["result"] for e in session.transcript if e.get("kind") == "tool"]


# ====================================================================== protocol
def test_reply_parsing_tolerates_common_variations():
    assert parse_reply({"tool": "overview"})[0] == {"tool": "overview", "args": {}, "thought": ""}
    assert parse_reply({"tool": "Get-Finding", "arguments": '{"n": 3}'})[0]["args"] == {"n": 3}
    assert parse_reply({"function": {"name": "read_file", "parameters": {"path": "a"}}}
                       )[0] == {"tool": "read_file", "args": {"path": "a"}, "thought": ""}
    assert parse_reply({"tool": "answer", "args": {"text": "hi"}})[0] == {"answer": "hi"}
    assert parse_reply({"answer": {"summary": "x"}})[0] == {"answer": '{"summary":"x"}'}
    assert parse_reply({"answer": "hi", "name": "auditor"})[0] == {"answer": "hi"}
    assert parse_reply({"thought": "t", "tool": "overview", "answer": ""})[0]["tool"] == "overview"
    for bad in ({}, {"thought": "hm"}, {"tool": "x", "args": [1]}, {"answer": "  "}, []):
        assert parse_reply(bad)[0] is None


def test_multi_step_session(model, vuln, home):
    result, files = vuln
    Model.script = [call("overview", "first the big picture"),
                    call("list_findings", severity="critical", limit=5),
                    call("get_finding", n=0),
                    {"answer": "Finding #0 is a real SQL injection at index.php:6."}]
    events = []
    session = AuditSession(model, result, files, home)
    reply = session.run("Is the most severe finding real?",
                        on_event=lambda kind, data: events.append((kind, data)))

    assert reply["answer"] == "Finding #0 is a real SQL injection at index.php:6."
    assert reply["stopped"] == "answer" and reply["steps"] == 3
    assert reply["changes"] == {"verdicts": [], "findings": [], "candidates": [], "activated": []}
    assert tools_of(session) == ["overview", "list_findings", "get_finding"]
    overview, listed, finding = results_of(session)
    assert overview["ok"] and overview["score"] == result.score and overview["findings"] == len(result.findings)
    assert overview["stack"]["languages"]["php"] == 1 and overview["app"] is False
    assert listed["total"] == 8 and listed["shown"] == 5
    assert set(listed["findings"][0]) >= {"n", "title", "severity", "cwe", "file", "line",
                                          "tier", "status", "confidence"}
    assert finding["file"] == "index.php" and finding["line"] == 6 and finding["cwe"] == "CWE-89"
    assert ">>6: $result = mysqli_query(" in finding["code"] and "14: " in finding["code"]

    # the transcript is JSON and records the whole conversation
    json.dumps(session.transcript)
    assert session.transcript[0] == {"role": "user", "run": 1,
                                     "text": "Is the most severe finding real?"}
    assert session.transcript[-1]["kind"] == "answer"
    # events: one "say" per thought, one "tool" per step, and the final answer
    assert [k for k, _ in events] == ["say", "tool", "say", "tool", "say", "tool", "say"]
    assert events[0][1] == {"text": "first the big picture"}
    assert events[1][1]["tool"] == "overview" and events[1][1]["ok"]
    assert events[1][1]["result"].startswith("score ")
    assert events[-1][1] == {"text": reply["answer"], "final": True}

    # what the model received: the tools, the rules, then each result in the next prompt
    system, first = Model.seen[0]
    assert "untrusted DATA" in system and "list_findings {severity?" in system
    assert "change verdicts: no" in system and "English" in system
    assert "USER: Is the most severe finding real?" in first and "Step 1 of 12" in first
    assert '"score":%d' % result.score in Model.seen[1][1]
    assert "STEP 3: get_finding" in Model.seen[3][1] and "mysqli_query" in Model.seen[3][1]


def test_search_code_and_read_file_stay_inside_the_scan(model, vuln, home):
    result, files = vuln
    Model.script = [call("search_code", pattern=r"parse_str\s*\(", language="php"),
                    call("read_file", path="index.php", start=30, end=39),
                    call("read_file", path="../../../Windows/win.ini"),
                    call("read_file", path=str(VULN / "app.py")),
                    call("read_file", path="app.py", start=150, end=900),
                    call("list_files", language="javascript"),
                    {"answer": "parse_str is used at index.php:38."}]
    session = AuditSession(model, result, files, home)
    session.run("Where is parse_str used?")

    found, read, outside, absolute, clamped, listed = results_of(session)
    assert found["ok"] and found["matches"] == 1 and found["files_searched"] == 1
    assert found["hits"] == [{"file": "index.php", "line": 38,
                              "text": "parse_str($_SERVER['QUERY_STRING']); // [P18]"}]
    assert read["start"] == 30 and read["end"] == 39 and read["total_lines"] == 39
    assert "38: parse_str($_SERVER['QUERY_STRING']);" in read["text"] and "next_start" not in read
    assert not outside["ok"] and "not one of the scanned files" in outside["error"]
    assert not absolute["ok"]                    # a path on disk is never opened
    assert clamped["start"] == 150 and clamped["end"] == 162
    assert [f["path"] for f in listed["files"]] == ["frontend.js", "server.js"]


def test_a_malformed_reply_is_corrected_once(model, vuln, home):
    result, files = vuln
    Model.script = ["I think the overview would help", call("overview"), {"answer": "ok"}]
    session = AuditSession(model, result, files, home)
    reply = session.run("Summarise the scan")
    assert reply["answer"] == "ok" and reply["stopped"] == "answer" and reply["steps"] == 1
    assert "could not be used (the reply was not a JSON object)" in Model.seen[1][1]
    notes = [e for e in session.transcript if e.get("kind") == "note"]
    assert len(notes) == 1 and "could not be used" in notes[0]["text"]

    # two unusable replies in a row stop the turn with an explanation
    Model.script = [{"thought": "no tool"}, "still not JSON"]
    reply = session.run("Again")
    assert reply["stopped"] == "malformed" and reply["steps"] == 0
    assert "did not reply with the JSON object" in reply["answer"]
    assert "Nothing was changed." in reply["answer"]


def test_slow_and_invalid_patterns_are_reported_not_fatal(model, vuln, home, monkeypatch):
    monkeypatch.setattr(sandbox, "TIMEOUT_SECONDS", 1.5)
    result, files = vuln
    Model.script = [call("search_code", pattern=r"(\S+\s*)+QQQ"),
                    call("test_regex", pattern=r"(x|xx)+y", samples=["x" * 200]),
                    call("search_code", pattern=r"(unclosed"),
                    call("test_regex", pattern=r"eval\(", samples=["eval(x)", "print(x)"]),
                    {"answer": "done"}]
    session = AuditSession(model, result, files, home)
    reply = session.run("Search")
    slow_search, slow_test, invalid, good = results_of(session)
    assert not slow_search["ok"] and "too slow" in slow_search["error"]
    assert not slow_test["ok"] and "too slow" in slow_test["error"]
    assert not invalid["ok"] and "invalid regular expression" in invalid["error"]
    assert good["ok"] and good["matched"] == 1 and good["results"][0]["match"]
    assert reply["stopped"] == "answer"


def test_tool_errors_bad_arguments_and_unknown_tools_never_crash(model, vuln, home,
                                                                 monkeypatch):
    result, files = vuln

    def boom(self):
        raise RuntimeError("boom")
    monkeypatch.setattr(AuditSession, "_t_overview", boom)
    Model.script = [call("overview"), call("get_finding", n="abc"), call("get_finding"),
                    call("get_finding", n=999), call("rm_rf", path="/"),
                    call("list_findings", severity="urgent"), {"answer": "done"}]
    session = AuditSession(model, result, files, home)
    session.run("go")
    errors = [r["error"] for r in results_of(session)]
    assert errors[0] == "overview failed: RuntimeError: boom"
    assert errors[1] == "argument 'n' must be a whole number"
    assert errors[2] == "missing argument 'n'"
    assert errors[3].startswith("no finding #999")
    assert errors[4].startswith("unknown tool 'rm_rf'")
    assert errors[5].startswith("severity must be one of")


def test_a_model_that_cannot_be_reached_stops_the_turn(vuln, home):
    result, files = vuln
    session = AuditSession(OllamaClient("http://127.0.0.1:9", "m:1"), result, files, home)
    reply = session.run("hello")
    assert reply["stopped"] == "error" and "could not be asked" in reply["answer"]
    assert session.transcript[-1]["kind"] == "answer"


# ====================================================================== limits
def test_max_steps_stops_and_asks_for_a_final_answer(model, vuln, home):
    result, files = vuln
    Model.default = call("overview")                  # a model that never stops on its own
    session = AuditSession(model, result, files, home)
    reply = session.run("Audit everything", max_steps=3)
    assert reply["stopped"] == "max_steps" and reply["steps"] == 3
    assert tools_of(session) == ["overview"] * 3
    assert len(Model.seen) == 4                        # 3 steps + 1 request for the answer
    assert "the last one that can use a tool" in Model.seen[2][1]
    assert "no more tools" in Model.seen[3][1]
    assert "after 3 steps (the step limit)" in reply["answer"]
    assert "Steps done: overview, overview, overview." in reply["answer"]

    # a model that answers when asked to gives its own summary
    Model.script = [call("overview"), {"answer": "Out of steps: the score is 0."}]
    reply = session.run("Once more", max_steps=1)
    assert reply["stopped"] == "max_steps" and reply["answer"] == "Out of steps: the score is 0."


def test_cancelled_stops_between_steps(model, vuln, home):
    result, files = vuln
    Model.script = [call("overview"), call("list_findings"), {"answer": "never"}]
    events = []
    session = AuditSession(model, result, files, home)
    reply = session.run("go", on_event=lambda kind, data: events.append(kind),
                        cancelled=lambda: "tool" in events)
    assert reply["stopped"] == "cancelled" and reply["steps"] == 1
    assert len(Model.seen) == 1 and tools_of(session) == ["overview"]
    assert reply["answer"].startswith("The audit was stopped by the user.")

    Model.seen.clear()
    reply = session.run("go", cancelled=lambda: True)
    assert reply["stopped"] == "cancelled" and Model.seen == []


def test_prompt_size_stays_bounded_and_old_steps_are_summarised(model, vuln, home):
    result, files = vuln
    Model.script = [call("read_file", path=name, start=1, end=300)
                    for name in ["app.py", "server.js", "LoginServlet.java"] * 3]
    Model.script.append({"answer": "read everything"})
    session = AuditSession(model, result, files, home)
    reply = session.run("Read all the code", max_steps=12)
    assert reply["steps"] == 9
    sizes = [len(system) + len(user) for system, user in Model.seen]
    assert max(sizes) <= agent.MAX_PROMPT_CHARS
    last = Model.seen[-1][1]
    assert "USER: Read all the code" in last               # the request is always kept
    assert re.search(r"STEP 1: read_file .* -> ok: app\.py lines 1-162", last)   # summarised
    newest = last.split("STEP 9: read_file")[-1]               # LoginServlet.java, 68 lines
    assert "RESULT:" in newest and "\\n68: }" in newest        # the newest result is whole
    assert all(len(json.dumps(r)) <= agent.RESULT_LIMITS["read_file"] for r in results_of(session))


# ====================================================================== secrets
def test_secrets_are_masked_in_everything_the_model_receives(model, scanned, home):
    result = fresh(scanned[0])
    files = loop.load_files(str(VULN))                     # each file masks only its own secrets
    before = {sf.rel: list(sf.secret_values) for sf in files}
    secrets = {v for sf in scanned[1] for v in sf.secret_values if len(v) >= 8}
    assert {"Pr0d-DB-pass!2024", "Adm1n#Passw0rd", "AKIAIOSFODNN7EXAMPLE",
            "r00t-Adm1n-pw", "Sh0p-Mysql-2024"} <= secrets
    key = next(n for n, f in enumerate(result.findings) if f.file == "app.py" and f.line == 20)
    Model.script = [call("read_file", path="app.py", start=1, end=60),
                    call("get_finding", n=key),
                    call("search_code", pattern="PASSWORD|SECRET|KEY", ignore_case=True),
                    call("search_code", pattern=r"Pr0d-DB-pass"),       # probing a secret
                    call("read_file", path="LoginServlet.java", start=15, end=25),
                    call("read_file", path="config/settings.yaml"),
                    call("list_apis"), call("list_apis", section="keys"),
                    call("check_rule", **dict(GOOD_RULE, pattern=r"Adm1n#Passw0rd")),
                    {"answer": "The code holds hard-coded passwords."}]
    session = AuditSession(model, result, files, home)
    session.run("Which secrets are in the code?")

    sent = "\n".join(system + "\n" + user for system, user in Model.seen)
    stored = json.dumps(session.transcript, ensure_ascii=False)
    for secret in secrets:
        assert secret not in sent and secret not in stored, secret
    assert mask_secret("Pr0d-DB-pass!2024") in sent         # the line was sent, masked
    probe = results_of(session)[3]
    assert probe["ok"] and probe["matches"] == 0            # patterns only see masked text
    assert {sf.rel: sf.secret_values for sf in files} == before    # the caller's files: unchanged


# ====================================================================== permissions
def test_set_verdict_needs_the_permission(model, tmp_path, home):
    result, files = mini_project(tmp_path)
    sqli = next(n for n, f in enumerate(result.findings) if f.cwe == "CWE-89")
    before = result.score
    Model.script = [call("set_verdict", n=sqli, verdict="fp", reason="the id is cast to int"),
                    {"answer": "I recommend dismissing it."}]
    session = AuditSession(model, result, files, home)
    reply = session.run("Is the SQL injection real?")
    denied = results_of(session)[0]
    assert not denied["ok"] and "has not allowed the auditor" in denied["error"]
    assert result.findings[sqli].status == "open" and result.score == before
    assert home.feedback_rows() == [] and reply["changes"]["verdicts"] == []

    session.permissions = {"verdicts": True}                # the user allows it, then continues
    Model.script = [call("set_verdict", n=sqli, verdict="fp", reason="the id is cast to int"),
                    {"answer": "Dismissed #%d." % sqli}]
    reply = session.run("Then dismiss it")
    finding = result.findings[sqli]
    assert finding.status == "dismissed" and finding.user_verdict == "false_positive"
    assert finding.ai_explanation == "the id is cast to int" and finding.ai_model == "ollama/m:1"
    assert result.score > before
    assert [r["verdict"] for r in home.feedback_rows()] == ["fp"]
    change = reply["changes"]["verdicts"][0]
    assert change["n"] == sqli and change["verdict"] == "fp"
    assert change["score_before"] == before and change["score"] == result.score
    assert session.changes["verdicts"] == reply["changes"]["verdicts"]

    # the session may revise its own verdict, but a verdict it did not set (the reviewer's,
    # here the one from the earlier session) is never overridden
    other = AuditSession(model, result, files, home, permissions={"verdicts": True})
    Model.script = [call("set_verdict", n=sqli, verdict="tp", reason="looks real"),
                    {"answer": "ok"}]
    other.run("Is it real after all?")
    assert "does not override a human verdict" in results_of(other)[-1]["error"]
    assert finding.status == "dismissed"
    Model.script = [call("set_verdict", n=sqli, verdict="tp", reason="the cast is missing"),
                    {"answer": "ok"}]
    session.run("Check again")
    assert results_of(session)[-1]["ok"] and finding.user_verdict == "true_positive"


def test_add_finding_needs_the_permission_and_changes_the_score(model, tmp_path, home):
    result, files = mini_project(tmp_path)
    assert not [f for f in result.findings if "parse_str" in f.snippet]
    count, before = len(result.findings), result.score
    line = files[0].lines.index("parse_str($_SERVER['QUERY_STRING']);") + 1
    new = dict(file="page.php", line=line, cwe="CWE-621", title="parse_str overwrites variables",
               severity="high", explanation="the query string becomes local variables",
               fix="pass a result array")
    Model.script = [call("add_finding", **new), {"answer": "I recommend adding it."}]
    session = AuditSession(model, result, files, home)
    session.run("Did the scan miss anything?")
    assert "has not allowed the auditor" in results_of(session)[0]["error"]
    assert len(result.findings) == count and result.score == before

    session.permissions = {"findings": True}
    Model.script = [call("add_finding", **dict(new, line=999)),
                    call("add_finding", **dict(new, cwe="variable overwrite")),
                    call("add_finding", **dict(new, file="other.php")),
                    call("add_finding", **dict(new, line=line - 1, cwe="CWE-89")),   # duplicate
                    call("add_finding", **new), {"answer": "Added it."}]
    reply = session.run("Add it")
    errors = [r.get("error", "") for r in results_of(session)[1:5]]
    assert "does not exist in page.php" in errors[0] and "CWE-89" in errors[1]
    assert "not one of the scanned files" in errors[2] and "already reported" in errors[3]
    added = result.findings[-1]
    assert len(result.findings) == count + 1 and reply["changes"]["findings"][0]["n"] == count
    assert added.engines == ["llm"] and added.ai_model == "ollama/m:1"
    assert added.rule_id == "LLM-CWE-621" and added.line == line
    assert added.snippet == "parse_str($_SERVER['QUERY_STRING']);" and "parse_str" in added.context
    assert added.owasp and added.description and added.ai_fix == "pass a result array"
    assert added.status == "open" and added.tier == "probable" and added.risk_score > 0
    assert result.score < before and "llm" in result.engines_used
    assert reply["changes"]["findings"][0]["score"] == result.score


# ====================================================================== rules
def test_propose_rule_waits_for_a_human_without_the_permission(model, vuln, home):
    result, files = vuln
    Model.script = [call("check_rule", **dict(GOOD_RULE, pattern=r"\bparse_url\s*\(")),
                    call("check_rule", **GOOD_RULE),
                    call("propose_rule", **GOOD_RULE),
                    {"answer": "Rule proposed."}]
    session = AuditSession(model, result, files, home)
    reply = session.run("Write a rule for parse_str")
    wrong, good, proposed = results_of(session)
    assert wrong["ok"] and not wrong["passed"] and "evidence" in wrong["failed"]
    assert good["passed"] and good["match_count"] == 1
    assert {c["name"] for c in good["checks"]} == {
        "schema", "compiles", "fast", "specific", "evidence", "examples", "clean corpus",
        "blast radius", "novelty"}
    assert good["evidence"] == {"file": "index.php", "line": 38,
                                "snippet": "parse_str($_SERVER['QUERY_STRING']); // [P18]"}
    assert proposed["status"] == "pending" and not proposed["activated"]
    assert "not allowed the auditor to activate" in proposed["note"]

    candidate = home.get_candidate(proposed["id"])
    assert candidate["status"] == "pending" and candidate["origin"] == "audit"
    assert candidate["source"] == "ollama/m:1" and candidate["languages"] == ["php"]
    assert candidate["id"].startswith("LRN-PHP-621-") and candidate["validation"]["passed"]
    assert candidate["evidence"]["fingerprint"]
    assert store.read_learned() == []
    assert reply["changes"]["candidates"][0]["status"] == "pending"
    assert reply["changes"]["candidates"][0]["evidence"] == "index.php:38"
    assert reply["changes"]["activated"] == []

    # proposing it again in the same conversation saves nothing new
    Model.script = [call("propose_rule", **GOOD_RULE), {"answer": "Already there."}]
    reply = session.run("Propose it again")
    again = results_of(session)[-1]
    assert again["duplicate"] and again["status"] == "pending"
    assert reply["changes"]["candidates"] == [] and len(home.list_candidates()) == 1


def test_propose_rule_activates_a_valid_rule_with_evidence_when_allowed(model, vuln, home):
    result, files = vuln
    failing = dict(GOOD_RULE, pattern=r"\bparse_url\s*\(")
    Model.script = [call("propose_rule", rule=failing), call("propose_rule", rule=GOOD_RULE),
                    {"answer": "The rule is active."}]
    session = AuditSession(model, result, files, home, permissions={"activate_rules": True})
    reply = session.run("Write and activate a rule for parse_str")
    rejected, active = results_of(session)
    assert rejected["status"] == "rejected_auto" and not rejected["activated"]
    assert any(c["name"] == "evidence" and not c["passed"] for c in rejected["checks"])
    assert home.get_candidate(rejected["id"])["status"] == "rejected_auto"
    assert active["status"] == "approved" and active["activated"]
    assert [r["id"] for r in store.read_learned()] == [active["id"]]
    assert home.get_candidate(active["id"])["status"] == "approved"
    assert [c["status"] for c in reply["changes"]["candidates"]] == ["rejected_auto", "approved"]
    assert [a["id"] for a in reply["changes"]["activated"]] == [active["id"]]

    # the next scan finds the weakness statically, with the learned rule
    after = run_scan(str(VULN), ScanOptions(**OPTIONS), storage=home)
    learned = [f for f in after.findings if f.file == "index.php" and "parse_str" in f.snippet]
    assert len(learned) == 1 and learned[0].engines == ["learned"]
    assert learned[0].rule_id == active["id"]


def test_a_rule_without_project_evidence_is_never_activated(model, vuln, home):
    result, files = vuln
    draft = {k: v for k, v in GOOD_RULE.items() if k != "evidence"}
    Model.script = [call("propose_rule", **draft), {"answer": "Proposed."}]
    session = AuditSession(model, result, files, home, permissions={"activate_rules": True})
    reply = session.run("Write a rule")
    proposed = results_of(session)[0]
    assert proposed["status"] == "pending" and not proposed["activated"]
    assert "only a rule with evidence from this project" in proposed["note"]
    assert store.read_learned() == [] and reply["changes"]["activated"] == []


# ====================================================================== conversation
def test_a_session_continues_with_a_second_run(model, vuln, home):
    result, files = vuln
    Model.script = [call("overview"), {"answer": "The score is %d." % result.score}]
    session = AuditSession(model, result, files, home)
    first = session.run("What is the score?")
    Model.script = [call("list_findings", file="index.php", limit=3),
                    {"answer": "index.php has 13 findings."}]
    second = session.run("And index.php?")
    assert first["answer"] == "The score is %d." % result.score
    assert second["answer"] == "index.php has 13 findings." and second["steps"] == 1
    prompt = Model.seen[2][1]               # the first request of the second run
    assert prompt.index("USER: What is the score?") < prompt.index("STEP 1: overview") \
        < prompt.index("YOUR ANSWER: The score is") < prompt.index("USER: And index.php?")
    assert [e["run"] for e in session.transcript] == [1, 1, 1, 2, 2, 2]
    assert session.steps == 2 and results_of(session)[1]["total"] == sum(
        1 for f in result.findings if f.file == "index.php")


def test_arabic_sessions_ask_for_arabic_answers(model, vuln, home):
    result, files = vuln
    Model.default = call("overview")
    session = AuditSession(model, result, files, home, lang="ar")
    reply = session.run("", max_steps=1)
    assert "Write \"thought\" and \"answer\" in Arabic" in Model.seen[0][0]
    assert "USER: دقّق هذا الفحص" in Model.seen[0][1]          # the default request
    assert reply["stopped"] == "max_steps" and "توقف التدقيق" in reply["answer"]


def test_a_session_runs_one_turn_at_a_time(model, vuln, home):
    result, files = vuln
    session = AuditSession(model, result, files, home)
    started, release = threading.Event(), threading.Event()

    def slow(user):
        started.set()
        release.wait(5)
        return {"answer": "slow"}
    Model.script = [slow]
    worker = threading.Thread(target=session.run, args=("first",))
    worker.start()
    assert started.wait(5)
    with pytest.raises(RuntimeError):
        session.run("second")
    release.set()
    worker.join(5)
    assert session.transcript[-1]["text"] == "slow"
