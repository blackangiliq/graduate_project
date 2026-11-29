"""Concurrent/local UI snapshots retain the newest independent request evidence."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from sca.models import ScanResult
from sca.storage import Storage


def record(time, **extra):
    return {"checked_at": "2026-11-29T20:%s:00+00:00" % time, **extra}


def test_stale_key_snapshot_cannot_drop_newer_endpoint_results(tmp_path):
    store = Storage(str(tmp_path / "checks.db"))
    sid = store.save_scan(ScanResult("synthetic.apk"))
    endpoint_writer, key_writer = store.load_scan(sid), store.load_scan(sid)
    endpoint_writer.endpoint_checks = {"ep1": record("10", status="empty"), "ep2": record("11", status="missing")}
    assert store.update_scan(endpoint_writer)
    key_writer.key_checks = {"key1": record("20", status="invalid")}
    key_writer.grade = "B"  # Other explicit scan-field updates retain their behavior.
    assert store.update_scan(key_writer)
    loaded = store.load_scan(sid)
    assert set(loaded.endpoint_checks) == {"ep1", "ep2"} and set(loaded.key_checks) == {"key1"}
    assert loaded.grade == "B" and key_writer.endpoint_checks == loaded.endpoint_checks
    endpoint_writer.endpoint_checks["ep3"] = record("21", status="empty")
    store.update_scan(endpoint_writer)
    assert set(store.load_scan(sid).key_checks) == {"key1"}


def test_newer_per_identity_wins_and_equal_time_metadata_is_added(tmp_path):
    store = Storage(str(tmp_path / "checks.db"))
    sid = store.save_scan(ScanResult("synthetic.apk", endpoint_checks={"ep": record("10", response_text="old")}))
    old, new = store.load_scan(sid), store.load_scan(sid)
    new.endpoint_checks["ep"] = record("20", response_text="new", http_status=200)
    store.update_scan(new)
    old.endpoint_checks["ep"]["response_text"] = "stale"
    store.update_scan(old)
    assert old.endpoint_checks["ep"]["response_text"] == "new"
    old.endpoint_checks["ep"]["probe_options"] = {"row_limit": 10}
    store.update_scan(old)
    saved = store.load_scan(sid).endpoint_checks["ep"]
    assert saved["response_text"] == "new" and saved["probe_options"] == {"row_limit": 10}


def test_two_concurrent_storage_instances_merge_independent_checks(tmp_path):
    path = str(tmp_path / "checks.db")
    stores = [Storage(path), Storage(path)]
    sid = stores[0].save_scan(ScanResult("synthetic.apk"))
    snapshots = [s.load_scan(sid) for s in stores]
    snapshots[0].endpoint_checks["ep"] = record("10", status="empty")
    snapshots[1].key_checks["key"] = record("11", status="invalid")
    barrier = Barrier(2)
    def save(i):
        barrier.wait(timeout=3)
        return stores[i].update_scan(snapshots[i])
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert all(pool.map(save, (0, 1)))
    saved = stores[0].load_scan(sid)
    assert set(saved.key_checks) == {"key"} and set(saved.endpoint_checks) == {"ep"}


def test_explicit_legacy_ref_removal_is_preserved_by_merge(tmp_path):
    store = Storage(str(tmp_path / "checks.db"))
    sid = store.save_scan(ScanResult("synthetic.apk", key_checks={"legacy": record("10"), "unrelated": record("12")}))
    scan = store.load_scan(sid)
    stale = store.load_scan(sid)
    scan.key_checks = {"current": record("20", legacy_ref="legacy")}
    store.update_scan(scan, removed_key_refs=["legacy"])
    assert set(store.load_scan(sid).key_checks) == {"current", "unrelated"}
    store.update_scan(stale)
    assert set(store.load_scan(sid).key_checks) == {"current", "unrelated"}
