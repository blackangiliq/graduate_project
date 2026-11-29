"""Local-only sequential anonymous endpoint checks and the saved-app batch."""
from __future__ import annotations

import threading

from .. import api_probe, firebase_check, google_key_check, keyrisk
from ..flutter.context import APP_KINDS
from ..keychecks import normalize_check, summarize_checks
from . import views
from .api_keys import check_one, keep_results, key_error_record
from .api_scans import entry_of, start_job
from .routes import authorized, bad_request, conflict, need, route

_RUN_LOCK = threading.Lock()


def _options(data):
    out = {name: need(data, name, bool, default=default) for name, default in (
        ("enumerate_paths", True), ("read_content", True), ("include_keys", True), ("resume", False))}
    for name, default, low, high in (("row_limit", 10, 1, 100), ("byte_limit", 32768, 256, 262144),
                                   ("max_targets", api_probe.DEFAULT_LIMIT, 1, api_probe.MAX_LIMIT)):
        value = need(data, name, int, default=default)
        if not low <= value <= high:
            raise bad_request("%s must be from %s to %s" % (name, low, high))
        out[name] = value
    return out


def _plan(entry, options, coverage=None):
    with entry.lock:
        return api_probe.plan_targets(views.apis_of(entry.result) or {},
            enumerate_paths=options["enumerate_paths"], max_targets=options["max_targets"], coverage=coverage)


def _budgets(options):
    return {**options, "max_targets_limit": api_probe.MAX_LIMIT, "page_limit": 1,
            "baseline_requests": "At most one nonexistent-path control per origin with a readable JSON response; included in http_requests.",
            "generic_row_limit": "Generic APIs may ignore pagination: the byte limit bounds their body; row_limit is enforced for Firebase only."}


@route("GET", "/api/scans/<sid>/endpoints", local=True)
def endpoints(request):
    entry = entry_of(request)
    options = _options({"enumerate_paths": request.q("enumerate_paths", "1") not in ("0", "false"),
                        "max_targets": request.int_q("max_targets", api_probe.DEFAULT_LIMIT, 1, api_probe.MAX_LIMIT)})
    coverage = {}
    targets = _plan(entry, options, coverage)
    with entry.lock:
        results = list(entry.result.endpoint_checks.values())
    return {"targets": targets, "results": results, "coverage": coverage,
            "summary": api_probe.summarize(results, planned=len(targets)), "budgets": _budgets(options),
            "dictionary": list(firebase_check.COMMON_PUBLIC_PATHS),
            "notes": ["Every extracted candidate remains visible, including exclusions and budget caps.",
                      "Guessed common Firebase paths do not establish existence. No recursive crawling or writes.",
                      "Firebase discovery retains at most 100 exact/candidate resources per app; enumeration coverage is bounded, not exhaustive.",
                      "All URL queries are removed before anonymous generic checks; no cookies or credentials are replayed.",
                      "Relative paths require a unique same-file origin. Broad compiled string pools do not prove a runtime binding.",
                      "Results are the latest saved check for each endpoint; changing preview options does not erase prior observations."],
            "active_jobs": [j.id for j in request.state.jobs.running("endpoints")
                            if entry.sid in getattr(j, "endpoint_scan_ids", [])]}


def latest_app_entries(state):
    """Newest saved scan for each normalized app-package target, without a hidden page cap."""
    seen, packages, entries, offset = set(), set(), [], 0
    while True:
        rows = state.storage().list_scans(limit=250, offset=offset)
        if not rows:
            break
        offset += len(rows)
        for row in rows:
            target = str(row["target"]).replace("\\", "/").rstrip("/").casefold()
            if target in seen:
                continue
            seen.add(target)
            entry = state.results.get("h%s" % row["id"])
            if (entry.result.app or {}).get("kind") in APP_KINDS:
                package = str((entry.result.app or {}).get("package") or "").strip().casefold()
                if package and package in packages:
                    continue
                if package:
                    packages.add(package)
                entries.append(entry)
        if len(rows) < 250:
            break
    return entries


def _save(request, entry, result, *, persist=True):
    with entry.lock:
        entry.result.endpoint_checks[result["id"]] = result
        if persist and entry.result.scan_id:
            return request.state.storage().update_scan(entry.result)
    return False


def _probe_options(options):
    return {name: options[name] for name in ("read_content", "row_limit", "byte_limit")}


def _reuse_endpoint(record, target, options):
    if not options["resume"] or not isinstance(record, dict) or not record.get("checked_at"):
        return False
    if target.get("skip_reason"):
        return record.get("status") == "skipped" and record.get("reason") == target["skip_reason"]
    return (record.get("status") != "skipped" and not record.get("checker_failed")
            and record.get("probe_options") == _probe_options(options))


def _reuse_key(record, options):
    if not options["resume"] or not isinstance(record, dict) or not record.get("checked_at") or record.get("checker_failed"):
        return False
    if record.get("provider") == "google" and record.get("status") not in ("not_testable", "skipped"):
        probes = normalize_check(record)["probes"]
        return set(google_key_check.SERVICES).issubset({p.get("operation") for p in probes})
    return True


def _start(request, entries, options):
    if not _RUN_LOCK.acquire(blocking=False):
        raise conflict("An endpoint batch is already running. Wait or cancel it before starting another.")
    try:
        plans = [(entry, _plan(entry, options)) for entry in entries]
    except BaseException:
        _RUN_LOCK.release()
        raise

    def work(job):
        job.endpoint_scan_ids = [entry.sid for entry in entries]
        completed_apps, all_results, all_keys, new_results, new_keys = [], [], [], [], []
        job.result = {"apps": completed_apps, "summary": api_probe.summarize([]),
                      "key_summary": summarize_checks([]), "partial": True, "options": dict(options),
                      "new_summary": api_probe.summarize([]), "new_key_summary": summarize_checks([]),
                      "reused_keys": 0, "reused_endpoints": 0, "requests_this_run": 0,
                      "request_counts_incomplete": False}
        try:
            total = sum(len(targets) + (len(views.inventory_keys(entry.result)) if options["include_keys"] else 0)
                        for entry, targets in plans)
            done = 0
            for entry, targets in plans:
                job.check()
                app_results, key_results = [], []
                app_result = {"sid": entry.sid, "target": entry.result.target, "summary": api_probe.summarize([], len(targets)),
                              "key_summary": summarize_checks([]), "complete": False,
                              "reused_keys": 0, "reused_endpoints": 0, "requests_this_run": 0}
                completed_apps.append(app_result)
                job.event("step", "Checking " + entry.result.target,
                          data={"phase": "app", "sid": entry.sid, "target": entry.result.target})
                if options["include_keys"]:
                    with entry.lock:
                        keys = views.inventory_keys(entry.result)
                    for key in keys:
                        job.check()
                        with entry.lock:
                            existing = keyrisk.lookup_check(key["item"], entry.result.key_checks, [k["item"] for k in keys])
                        if _reuse_key(existing, options):
                            record = normalize_check(existing)
                            app_result["reused_keys"] += 1
                            job.result["reused_keys"] += 1
                        else:
                            job.event("step", "Checking credential " + key["id"],
                                data={"phase": "key", "sid": entry.sid, "target": entry.result.target,
                                      "key": key["id"], "index": done + 1, "total": total})
                            try:
                                record = check_one(key, keys, list(google_key_check.SERVICES), True)
                            except Exception:
                                record = key_error_record(key)
                            keep_results(request, entry, [record])
                            new_keys.append(record)
                            job.result["new_key_summary"] = summarize_checks(new_keys)
                            app_result["requests_this_run"] += record["counts"]["attempted"]
                            job.result["requests_this_run"] += record["counts"]["attempted"]
                            if record.get("request_count_known") is False:
                                job.result["request_counts_incomplete"] = True
                                job.event("result", record["summary"], data={"phase": "key_error", "sid": entry.sid, "key": key["id"]})
                        key_results.append(record)
                        all_keys.append(record)
                        app_result["key_summary"] = summarize_checks(key_results)
                        job.result["key_summary"] = summarize_checks(all_keys)
                        done += 1
                        job.set_progress(done / max(total, 1))
                baselines = {}
                for index, target in enumerate(targets):
                    job.check()
                    event = {"phase": "endpoint", "sid": entry.sid, "target": entry.result.target,
                             "id": target["id"], "url": target["url"], "index": done + 1, "total": total}
                    with entry.lock:
                        existing = entry.result.endpoint_checks.get(target["id"])
                    reused = _reuse_endpoint(existing, target, options)
                    if reused:
                        record = existing
                        app_result["reused_endpoints"] += 1
                        job.result["reused_endpoints"] += 1
                        control = record.get("baseline") or {}
                        if control.get("url"):
                            origin = control["url"].split("/__sca_nonexistent_", 1)[0]
                            baselines[origin] = {k: v for k, v in control.items() if k not in ("url", "attempted")}
                    else:
                        if not target.get("skip_reason"):
                            job.event("step", "Anonymous GET " + target["url"], data=event)
                        record = api_probe.probe_target(target, read_content=options["read_content"],
                            row_limit=options["row_limit"], byte_limit=options["byte_limit"], baselines=baselines,
                            check=job.check)
                        record["probe_options"] = _probe_options(options)
                        _save(request, entry, record, persist=record["attempted"] or index == len(targets) - 1)
                        new_results.append(record)
                        job.result["new_summary"] = api_probe.summarize(new_results)
                        app_result["requests_this_run"] += record["http_requests"]
                        job.result["requests_this_run"] += record["http_requests"]
                    app_results.append(record)
                    all_results.append(record)
                    app_result["summary"] = api_probe.summarize(app_results, len(targets))
                    job.result["summary"] = api_probe.summarize(all_results, sum(len(t) for _, t in plans))
                    if record["attempted"] and not reused:
                        job.event("result", "%s: %s" % (target["url"], record["status"]),
                                  data={**event, "status": record["status"], "record_count": record["record_count"], "risk": record["risk"]})
                    done += 1
                    job.set_progress(done / max(total, 1))
                app_result["complete"] = True
                job.event("result", "Finished " + entry.result.target,
                          data={"phase": "app_result", **app_result})
            job.result["partial"] = False
            return job.result
        finally:
            _RUN_LOCK.release()

    try:
        job = start_job(request, "endpoints", work)
    except BaseException:
        _RUN_LOCK.release()
        raise
    return {"job": job.id, "apps": [{"sid": entry.sid, "target": entry.result.target} for entry in entries],
            "targets": sum(len(targets) for _, targets in plans), "budgets": _budgets(options)}


@route("POST", "/api/scans/<sid>/endpoints/test", local=True)
def test_endpoints(request):
    data = request.json()
    authorized(data)
    # Current-app pane defaults to endpoints only; history defaults to keys as well.
    options = _options({"include_keys": False, **data})
    return _start(request, [entry_of(request)], options)


@route("POST", "/api/endpoints/test-history", local=True)
def test_history(request):
    data = request.json()
    authorized(data)
    entries = latest_app_entries(request.state)
    if not entries:
        raise bad_request("No saved APK/app-package scans are available.")
    return _start(request, entries, _options(data))
