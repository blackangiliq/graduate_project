"""Anonymous endpoint plans/transports use synthetic data and mocked networking only."""
import json
import socket
import time
from types import SimpleNamespace

import pytest

from sca import api_probe
from sca.models import ScanResult
from sca.storage import Storage
from sca.web import api_endpoints
from sca.web.jobs import Job
from sca.web.routes import Request, find
from sca.web.server import _load_api
from sca.web.state import AppState


def endpoint(url="https://api.synthetic-example.org/api/items", **extra):
    return {"url": url, "locations": [{"file": "lib/client.dart", "line": 4}], **extra}


def target(url="https://api.synthetic-example.org/api/items", **extra):
    return {"id": api_probe.endpoint_id(url), "url": url, "kind": "api", "method": "GET",
            "provenance": "observed", "source": "synthetic fixture", **extra}


def response(value, code=200, **extra):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return {"raw": raw, "http_status": code, "content_type": "application/json",
            "bytes_read": len(raw), "truncated": False, **extra}


@pytest.fixture(autouse=True)
def no_external_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("This test must not contact a real network")
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)


def test_plan_prioritizes_observed_api_over_guesses_and_keeps_caps():
    apis = {"endpoints": [endpoint()], "firebase": {"project_id": "synthetic-project"}}
    plan = api_probe.plan_targets(apis, enumerate_paths=True, max_targets=1)
    eligible = [p for p in plan if not p.get("skip_reason")]
    assert len(eligible) == 1 and eligible[0]["kind"] == "api"
    assert any(p.get("budget_excluded") and p["provenance"] == "guessed" for p in plan)


@pytest.mark.parametrize("item", [
    endpoint("https://sns.cn-north-1.amazonaws.com.cn/"),
    endpoint("https://compute.cloud-aws.adc-e.uk/"),
    endpoint("https://api.metrics.cloud.adc-e.uk/"),
    endpoint("debug.firebase.analytics.app", host_only=True),
    endpoint("https://www.synthetic-example.org/privacy"),
    endpoint("https://api.synthetic-example.org/delete/account"),
    endpoint("https://api.synthetic-example.org/api/49AB08CD12EF34AB56CD78EF"),
    endpoint("https://api.third-party.org/api/events", category="sdk"),
    endpoint("https://api.synthetic-example.org:underthe/path"),
    endpoint("https://169.254.169.254/api/"),
])
def test_unsafe_or_non_api_targets_stay_visible_but_skipped(item):
    plan = api_probe.plan_targets({"endpoints": [item]})
    assert plan and all(p.get("skip_reason") for p in plan)


def test_original_queries_never_replayed_or_retained():
    plan = api_probe.plan_targets({"endpoints": [endpoint("https://api.synthetic-example.org/api/items?auth=synthetic-secret#token")]})
    assert plan[0]["url"] == "https://api.synthetic-example.org/api/items"
    assert "synthetic-secret" not in json.dumps(plan)


def test_observed_base_call_and_relative_prefix_binding():
    apis = {"calls": [{"kind": "base_url", "method": "BASE", "target": "https://backend.synthetic-example.org/v2/",
                       "file": "lib/client.dart", "line": 1}],
            "paths": [{"path": "items", "locations": [{"file": "lib/client.dart", "line": 2}]}]}
    plan = api_probe.plan_targets(apis)
    assert any(p["url"] == "https://backend.synthetic-example.org/v2/items" and not p.get("skip_reason") for p in plan)


@pytest.mark.parametrize("path,file", [("//other.synthetic-example.org/api/items", "lib/client.dart"),
                                       ("/api/users", "lib/arm64-v8a/libapp.so"),
                                       ("/api/users", "_decoded_literals/strings.txt")])
def test_relative_paths_cannot_escape_origin_or_bind_from_native_pool(path, file):
    apis = {"calls": [{"kind": "base_url", "method": "BASE", "target": "https://api.synthetic-example.org/",
                       "file": file, "line": 1}],
            "paths": [{"path": path, "locations": [{"file": file, "line": 2}]}]}
    plan = api_probe.plan_targets(apis)
    assert any(p["url"] == path and p.get("skip_reason") for p in plan)


def test_derived_root_upgrades_an_observed_web_link_skip():
    plan = api_probe.plan_targets({"endpoints": [endpoint("https://backend.synthetic-example.org/"),
                                               endpoint("https://backend.synthetic-example.org/api/items")]})
    root = next(p for p in plan if p["url"] == "https://backend.synthetic-example.org/")
    assert root["provenance"] == "derived" and not root.get("skip_reason")


def test_known_shared_map_bucket_is_not_probed():
    plan = api_probe.plan_targets({"firebase": {"storage_buckets": ["ge-map-overlays.appspot.com"]}})
    assert plan[0]["skip_reason"] and "map SDK" in plan[0]["skip_reason"]


def test_firebase_discovery_cap_is_visible():
    coverage = {}
    plan = api_probe.plan_targets({"firebase": {"project_ids": ["project-one", "project-two", "project-three", "project-four", "project-five", "project-six", "project-seven"]}},
                                 enumerate_paths=True, max_targets=200, coverage=coverage)
    assert coverage["firebase"]["total"] == 105
    assert len(plan) == 105 and sum(bool(p.get("budget_excluded")) for p in plan) == 5


@pytest.mark.parametrize("value,expected,count", [([{"id": 1}, {"id": 2}], "reachable_json", 2),
                                                  ({"data": []}, "empty", 0),
                                                  (None, "empty", 0),
                                                  ({"version": "1"}, "reachable_json", 1),
                                                  ({"error": "access denied"}, "inconclusive", None),
                                                  (0, "inconclusive", None),
                                                  (b"NaN", "inconclusive", None)])
def test_json_rows_are_exact_and_errors_are_not_success(monkeypatch, value, expected, count):
    monkeypatch.setattr(api_probe, "read_url", lambda url, n: response({"error": "missing"}, 404) if "__sca_" in url else response(value))
    result = api_probe.probe_target(target())
    assert result["status"] == expected and result["record_count"] == count
    assert result["attempted"] is True


def test_soft_404_control_and_actual_request_accounting(monkeypatch):
    monkeypatch.setattr(api_probe, "read_url", lambda url, n: response({"message": "generic fallback"}))
    cache = {}
    first = api_probe.probe_target(target(), baselines=cache)
    second = api_probe.probe_target(target("https://api.synthetic-example.org/api/other"), baselines=cache)
    assert first["status"] == second["status"] == "inconclusive"
    assert first["record_count"] is None and first["http_requests"] == 2
    assert second["http_requests"] == 1 and second["baseline_reused"]
    assert api_probe.summarize([first, second])["http_requests"] == 3


@pytest.mark.parametrize("extra", [{"content_type": "text/html"}, {"content_encoding": "gzip"}, {"truncated": True}])
def test_non_json_and_truncated_responses_never_claim_records(monkeypatch, extra):
    monkeypatch.setattr(api_probe, "read_url", lambda url, n: response({"id": 1}, **extra))
    result = api_probe.probe_target(target())
    assert result["status"] == "inconclusive" and result["record_count"] is None


def test_config_path_is_not_automatically_low_risk_metadata(monkeypatch):
    monkeypatch.setattr(api_probe, "read_url", lambda url, n: response({"error": "missing"}, 404) if "__sca_" in url else response({"private_data": [{"id": 1}]}))
    result = api_probe.probe_target(target("https://api.synthetic-example.org/api/config"))
    assert result["status"] == "reachable_json" and result["risk"]["level"] == "medium"


def test_transport_rejects_mixed_private_dns_before_connect(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 443)), (2, 1, 6, "", ("127.0.0.1", 443))])
    result = api_probe.probe_target(target())
    assert result["status"] == "skipped" and not result["attempted"] and result["http_requests"] == 0


def test_transport_pins_validated_ip_no_redirects_or_auth(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 443))])
    sent = {}
    class Connection:
        def __init__(self, host, ip, port, timeout):
            sent.update(host=host, ip=ip)
        def request(self, method, path, headers):
            sent.update(method=method, path=path, headers=headers)
        def getresponse(self):
            return SimpleNamespace(status=302, getheader=lambda *a: "text/html", read=lambda n: b"redirect")
        def close(self):
            pass
    monkeypatch.setattr(api_probe, "_PinnedHTTPS", Connection)
    result = api_probe.probe_target(target())
    assert result["http_status"] == 302 and result["http_requests"] == 1
    assert sent["ip"] == "8.8.8.8" and sent["host"] == "api.synthetic-example.org"
    assert sent["method"] == "GET" and not {"Authorization", "Cookie"} & sent["headers"].keys()


@pytest.mark.parametrize("evidence,status,count", [
    ({"outcome": "not_found_or_unavailable", "reason": {"code": 404}}, "missing", None),
    ({"outcome": "anonymous_operation_allowed", "records_returned": 0, "has_data": True, "content_read": False, "child_keys_returned": 2}, "public_metadata", 0),
    ({"outcome": "anonymous_operation_allowed", "records_returned": 0, "has_data": False}, "empty", 0),
    ({"outcome": "anonymous_operation_allowed", "records_returned": 2, "has_data": True, "content_read": True}, "reachable_json", 2),
])
def test_firebase_scopes_and_counts(monkeypatch, evidence, status, count):
    monkeypatch.setattr(api_probe.firebase_check, "check_firebase", lambda *a, **kw: {"endpoint": "https://synthetic.firebaseio.com/.json?limitToFirst=10", **evidence})
    result = api_probe.probe_target(target(kind="firebase", firebase_kind="rtdb", firebase_target="https://synthetic.firebaseio.com"))
    assert result["status"] == status and result["record_count"] == count
    assert isinstance(result["reason"], str) and result["request_url"].endswith("limitToFirst=10")


def test_endpoint_checks_persist_independently_and_load_legacy(tmp_path):
    store = Storage(str(tmp_path / "scan.db"))
    result = ScanResult("fixture.apk", endpoint_checks={"ep1": {"status": "empty", "record_count": 0, "response_text": "null"}})
    sid = store.save_scan(result)
    loaded = store.load_scan(sid)
    assert loaded.endpoint_checks == result.endpoint_checks and loaded.key_checks == {}
    with store._connect() as connection:
        data = result.to_dict(); data.pop("endpoint_checks")
        connection.execute("UPDATE scans SET result_json=? WHERE id=?", (json.dumps(data), sid))
    assert store.load_scan(sid).endpoint_checks == {}


def test_history_deduplicates_package_and_uses_newest_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path))
    state = AppState(local_view=True)
    for name, package in (("old/base.apk", "org.synthetic.app"), ("other.apk", "org.synthetic.other"), ("new/folder", "org.synthetic.app")):
        state.storage().save_scan(ScanResult(name, app={"kind": "apk", "package": package}))
    entries = api_endpoints.latest_app_entries(state)
    assert [e.result.target for e in entries] == ["new/folder", "other.apk"]


def test_endpoint_routes_are_local_only():
    _load_api()
    for method, path in (("GET", "/api/scans/h1/endpoints"), ("POST", "/api/scans/h1/endpoints/test"), ("POST", "/api/endpoints/test-history")):
        assert find(method, path)[0].local is True


def test_sequential_job_saves_partial_progress_before_cancellation(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path))
    state = AppState(local_view=True)
    scan = ScanResult("synthetic.apk", app={"kind": "apk"}, visible_apis={"endpoints": [endpoint(), endpoint("https://api.synthetic-example.org/api/other")]})
    state.storage().save_scan(scan)
    entry = state.results.add(scan)
    request = Request(state, "POST", "", {"sid": entry.sid}, "", {}, _json={"authorized": True, "include_keys": False})
    original = api_endpoints._save
    def save_and_cancel(request, entry, record, **kw):
        saved = original(request, entry, record, **kw)
        state.jobs.running("endpoints")[0].cancel()
        return saved
    monkeypatch.setattr(api_endpoints, "_save", save_and_cancel)
    monkeypatch.setattr(api_probe, "read_url", lambda url, n: response(None, 204))
    started = api_endpoints.test_endpoints(request)
    deadline = time.time() + 3
    while state.jobs.get(started["job"]).state == "running" and time.time() < deadline:
        time.sleep(.01)
    job = state.jobs.get(started["job"])
    assert job.state == "cancelled" and job.result["partial"] is True
    saved = state.storage().load_scan(scan.scan_id)
    assert len(saved.endpoint_checks) == 1 and job.result["summary"]["attempted"] == 1


def test_history_defaults_include_keys_and_rejects_unbounded_requests():
    assert api_endpoints._options({})["include_keys"] is True
    for data in ({"max_targets": 201}, {"byte_limit": 999999}, {"row_limit": True}):
        with pytest.raises(Exception):
            api_endpoints._options(data)


def _wait_job(state, job_id):
    deadline = time.time() + 3
    while state.jobs.get(job_id).state == "running" and time.time() < deadline:
        time.sleep(.01)
    return state.jobs.get(job_id)


def test_resume_reuses_saved_endpoints_without_repeating_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path))
    state = AppState(local_view=True)
    scan = ScanResult("synthetic.apk", app={"kind": "apk"}, visible_apis={"endpoints": [endpoint()]})
    state.storage().save_scan(scan)
    entry = state.results.add(scan)
    request = Request(state, "POST", "", {"sid": entry.sid}, "", {}, _json={"authorized": True, "include_keys": False})
    calls = []
    def read(url, limit):
        calls.append(url)
        return response(None, 204)
    monkeypatch.setattr(api_probe, "read_url", read)
    first = _wait_job(state, api_endpoints.test_endpoints(request)["job"])
    assert first.state == "done" and len(calls) == 2
    assert all(r.get("probe_options") == {"read_content": True, "row_limit": 10, "byte_limit": 32768} for r in scan.endpoint_checks.values())
    request._json["resume"] = True
    resumed = _wait_job(state, api_endpoints.test_endpoints(request)["job"])
    assert resumed.state == "done" and len(calls) == 2
    assert resumed.result["summary"]["attempted"] == 2
    assert resumed.result["requests_this_run"] == 0 and resumed.result["new_summary"]["attempted"] == 0
    assert resumed.result["reused_endpoints"] == 2
    request._json["byte_limit"] = 512
    changed = _wait_job(state, api_endpoints.test_endpoints(request)["job"])
    assert changed.state == "done" and len(calls) == 4 and changed.result["reused_endpoints"] == 0


def test_resume_does_not_reuse_missing_options_or_budget_skips_as_live_checks():
    options = api_endpoints._options({"resume": True})
    existing = {"checked_at": "2026-11-29", "status": "empty"}
    assert not api_endpoints._reuse_endpoint(existing, target(), options)
    existing.update(status="skipped", reason="Per-app target budget reached", probe_options=api_endpoints._probe_options(options))
    assert not api_endpoints._reuse_endpoint(existing, target(), options)


def test_batch_isolates_key_failure_and_resumes_completed_keys(tmp_path, monkeypatch):
    from sca import keyrisk
    from sca.keychecks import normalize_check
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path))
    state = AppState(local_view=True)
    scan = ScanResult("synthetic.apk", app={"kind": "apk"})
    state.storage().save_scan(scan)
    entry = state.results.add(scan)
    keys = [{"id": "k%d" % i, "value": "synthetic-%d" % i, "item": {"type": "Unknown", "value_sha256": str(i) * 64}} for i in (1, 2)]
    monkeypatch.setattr(api_endpoints.views, "inventory_keys", lambda r: keys)
    calls = []
    def check(key, *args):
        calls.append(key["id"])
        if key["id"] == "k1":
            raise ValueError("DO-NOT-LOG-THIS-SECRET")
        return normalize_check({"ref": keyrisk.key_ref(key["item"]), "id": key["id"], "status": "not_testable",
                                "checked_at": "2026-11-29", "summary": "No provider", "details": {}})
    monkeypatch.setattr(api_endpoints, "check_one", check)
    request = Request(state, "POST", "", {"sid": entry.sid}, "", {}, _json={"authorized": True, "include_keys": True})
    first = _wait_job(state, api_endpoints.test_endpoints(request)["job"])
    assert first.state == "done" and calls == ["k1", "k2"]
    assert len(state.storage().load_scan(scan.scan_id).key_checks) == 2
    assert "DO-NOT-LOG" not in json.dumps(first.snapshot()) + json.dumps(scan.key_checks)
    assert first.result["request_counts_incomplete"] is True
    request._json["resume"] = True
    resumed = _wait_job(state, api_endpoints.test_endpoints(request)["job"])
    assert resumed.state == "done" and calls == ["k1", "k2", "k1"]
    assert resumed.result["reused_keys"] == 1
