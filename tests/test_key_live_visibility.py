"""Local originals and incremental key results, without outbound test traffic."""
import hashlib
import json
import time

from sca import keyrisk
from sca.keychecks import normalize_check
from sca.models import ScanResult
from sca.web import api_keys, api_scans, views
from sca.web.routes import Request
from sca.web.state import AppState


def test_local_config_env_firebase_and_alerts_use_exact_originals():
    value = "AIza" + "X" * 35
    other = "synthetic-password-alpha"
    source = {"values_visible": True,
        "keys": [{"value": value, "type": "Google API key", "service": "Google"},
                 {"value": other, "type": "Password", "service": "Password"}],
        "config": [{"name": "apiKey", "value": value, "secret": True}],
        "env": [{"name": "PASSWORD", "value": other, "secret": True}],
        "firebase": {"api_keys": [value]},
        "alerts": [{"code": "key", "args": ["Password", other, "config:1"], "file": "config", "line": 1}]}
    scan = ScanResult("synthetic", visible_apis=source)
    local = views.inventory_view(scan, local_view=True)
    assert local["config"][0]["value"] == value and local["config"][0]["secret"] is True
    assert local["env"][0]["value"] == other
    assert local["firebase"]["project"]["api_keys"] == [value]
    assert local["alerts"][0]["args"][1] == other and other in local["alerts"][0]["text"]
    masked = views.inventory_view(scan)
    assert value not in json.dumps(masked) and other not in json.dumps(masked)
    assert source["config"][0]["value"] == value  # No mutation of archive originals.


def test_key_result_is_saved_and_visible_before_later_cancellation(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path))
    state = AppState(local_view=True)
    keys = [{"id": "k%d" % n, "value": "synthetic-value-%d" % n,
             "item": {"type": "Synthetic credential", "value_sha256": hashlib.sha256(str(n).encode()).hexdigest()}}
            for n in (1, 2)]
    scan = ScanResult("synthetic", visible_apis={"values_visible": True, "keys": [
        {**key["item"], "value": key["value"]} for key in keys]})
    state.storage().save_scan(scan)
    entry = state.results.add(scan)
    request = Request(state, "POST", "", {"sid": entry.sid}, "", {},
                      _json={"authorized": True, "firebase": False})
    original_keep = api_keys.keep_results
    calls = []

    def checker(key, *args):
        calls.append(key["id"])
        return normalize_check({"id": key["id"], "ref": keyrisk.key_ref(key["item"]),
            "status": "not_testable", "summary": "No supported live checker", "details": {},
            "assessment": {"danger": 1, "level": "info"}, "checked_at": "2026-11-29T20:00:00Z"})

    def save_then_cancel(request, entry, records, resources=()):
        saved = original_keep(request, entry, records, resources)
        if records:
            job = state.jobs.running("keys")[0]
            active = api_scans.inventory(Request(state, "GET", "", {"sid": entry.sid}, "", {}))
            assert active["active_key_jobs"] == [job.id]
            assert active["keys"][0]["check"]["status"] == "not_testable"
            job.cancel()
        return saved

    monkeypatch.setattr(api_keys, "check_one", checker)
    monkeypatch.setattr(api_keys, "keep_results", save_then_cancel)
    started = api_keys.test_keys(request)
    deadline = time.time() + 3
    job = state.jobs.get(started["job"])
    while job.state == "running" and time.time() < deadline:
        time.sleep(.01)
    assert job.state == "cancelled" and calls == ["k1"]
    assert job.result["partial"] is True and job.result["sid"] == entry.sid
    assert job.result["saved"] is True and len(job.result["keys"]) == 1
    assert job.result["counts"]["not_tested"] == 1
    assert len(state.storage().load_scan(scan.scan_id).key_checks) == 1
