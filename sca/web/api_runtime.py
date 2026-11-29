"""Runtime analysis (sca.dynamic): the Android lab environment, live captures (local mode),
imported capture files, and the recorded sessions of a scan."""
from __future__ import annotations

import json
import secrets
from typing import Any, Dict

from .api_scans import entry_of, start_job
from .jobs import Job
from .routes import Request, bad_request, need, not_found, route

MAX_IMPORT_BYTES = 64 << 20
HOSTED_ENVIRONMENT = {"available": False, "devices": [], "capabilities": {}, "reasons": [
    "Live capture requires a connected Android lab. Import its capture JSON to inspect it here."]}


@route("GET", "/api/runtime/environment")
def environment(request: Request) -> Dict[str, Any]:
    state = request.state
    if state.hosted:
        return HOSTED_ENVIRONMENT

    def compute():
        from ..dynamic.environment import environment as probe
        return probe()
    if request.q("refresh") == "1":
        state.forget("runtime-environment")
    return state.cached("runtime-environment", 5, compute)


@route("POST", "/api/runtime/restart-observer", local=True)
def restart_observer(request: Request) -> Dict[str, Any]:
    from ..dynamic.environment import restart_lab_observer
    serial = need(request.json(), "serial", str, required=True)
    try:
        return restart_lab_observer(serial)
    except ValueError as exc:
        raise bad_request(str(exc))
    finally:
        request.state.forget("runtime-environment")


def _saved(state, entry) -> int:
    """The history id of the scan; a capture is archived with it (as the dashboard does,
    a scan that was not saved is saved now)."""
    with entry.lock:
        if entry.result.scan_id is None:
            entry.result.scan_id = state.storage().save_scan(entry.result)
            state.results.alias(entry)
        return entry.result.scan_id


@route("POST", "/api/scans/<sid>/runtime/capture", local=True)
def capture(request: Request) -> Dict[str, Any]:
    from ..storage import data_dir
    state = request.state
    entry = entry_of(request)
    data = request.json()
    package = (entry.result.app or {}).get("package")
    if not package:
        raise bad_request("Select a scanned Android application first.")
    if data.get("package") not in (None, package):
        raise bad_request("Runtime package does not match the selected scan")
    serial = need(data, "serial", str, required=True)
    duration = need(data, "duration", float, default=30)
    if not 10 <= duration <= 300:
        raise bad_request("duration must be from 10 to 300 seconds")
    mode = data.get("mode", "spawn")
    if mode not in ("spawn", "attach"):
        raise bad_request("mode must be spawn or attach")
    native_hooks = need(data, "native_hooks", bool, default=True)
    from ..dynamic import CaptureOptions
    try:                           # the identifiers are checked before anything runs
        CaptureOptions(package=package, serial=serial, duration_seconds=duration,
                       spawn=mode == "spawn", native_hooks=native_hooks)
    except ValueError as exc:
        raise bad_request(str(exc))

    def work(job: Job) -> Dict[str, Any]:
        from ..dynamic import run_capture
        from ..dynamic.environment import forward_frida, install_target
        scan_id = _saved(state, entry)
        spawn = mode == "spawn"
        installed = None
        if spawn:
            job.event("step", "Installing the app on %s" % serial)
            installed = install_target(entry.result.target, serial=serial)
            if not installed["success"]:
                raise ValueError("; ".join(installed["errors"]))
        job.check()
        job.event("step", "Forwarding the lab observer")
        endpoint = forward_frida(serial)
        options = CaptureOptions(package=package, serial=serial, duration_seconds=duration,
                                 frida_host=endpoint, spawn=spawn, native_hooks=native_hooks)
        job.event("step", "Capturing for %d seconds" % duration)
        result = run_capture(options, data_dir() / "runtime" / str(scan_id),
                             decoded_files=entry.result.decoded_files)
        if installed is not None:
            result["installation"] = installed
        capture_id = state.storage().save_dynamic_session(scan_id, result)
        result.update(capture_id=capture_id, scan_id=scan_id)
        job.event("result", "Capture %s: %s" % (capture_id, result.get("status")))
        state.forget("runtime-environment")
        return {"capture_id": capture_id, "sid": "h%d" % scan_id, "status": result.get("status"),
                "session": result}

    return {"job": start_job(request, "runtime", work, lambda exc: (
        "Runtime capture could not finish: %s" % exc)).id}


@route("POST", "/api/scans/<sid>/runtime/import", body="raw",
       limit=lambda state: MAX_IMPORT_BYTES)
def import_capture(request: Request) -> Dict[str, Any]:
    from ..dynamic import validate_capture
    state = request.state
    entry = entry_of(request)
    package = (entry.result.app or {}).get("package")
    if not package:
        raise bad_request("Select a scanned Android application first")
    try:
        capture_data = validate_capture(json.loads((request.raw or b"").decode("utf-8")))
    except (UnicodeDecodeError, ValueError) as exc:
        raise bad_request("The runtime capture could not be imported: %s" % (
            "invalid JSON" if state.hosted else exc))
    if capture_data.get("package") != package:
        raise bad_request("The imported package does not match the selected scan")
    capture_data["imported_external"] = True
    if state.hosted:
        capture_data["capture_id"] = "r" + secrets.token_hex(8)
        with entry.lock:
            entry.runtime.insert(0, capture_data)
            del entry.runtime[20:]
    else:
        scan_id = _saved(state, entry)
        capture_data["capture_id"] = state.storage().save_dynamic_session(scan_id, capture_data)
        capture_data["scan_id"] = scan_id
    return {"session": capture_data, "sid": entry.sid}


def _summary(capture_data: Dict[str, Any]) -> Dict[str, Any]:
    return {"capture_id": capture_data.get("capture_id"), "scan_id": capture_data.get("scan_id"),
            "session_id": capture_data.get("session_id", ""),
            "package": capture_data.get("package", ""), "serial": capture_data.get("serial", ""),
            "started_at": capture_data.get("started_at", ""),
            "status": capture_data.get("status", ""),
            "event_count": len(capture_data.get("events") or []),
            "observation_count": len(capture_data.get("observations") or []),
            "imported_external": bool(capture_data.get("imported_external"))}


@route("GET", "/api/scans/<sid>/runtime/sessions")
def sessions(request: Request) -> Dict[str, Any]:
    state = request.state
    entry = entry_of(request)
    if state.hosted:
        with entry.lock:
            return {"sessions": [_summary(c) for c in entry.runtime]}
    scan_id = entry.result.scan_id
    return {"sessions": state.storage().list_dynamic_sessions(scan_id) if scan_id else []}


@route("GET", "/api/runtime/sessions/<capture>")
def session(request: Request) -> Dict[str, Any]:
    state = request.state
    capture_id = request.params["capture"]
    sid = request.q("sid")
    if state.hosted:
        if not sid:
            raise bad_request("sid is required")
        entry = state.results.get(sid)
        with entry.lock:
            found = next((c for c in entry.runtime if c.get("capture_id") == capture_id), None)
        if found is None:
            raise not_found("No runtime capture %s" % capture_id)
        return found
    if not capture_id.isdigit():
        raise not_found("No runtime capture %s" % capture_id)
    scan_id = None
    if sid:
        scan_id = state.results.get(sid).result.scan_id
        if scan_id is None:
            raise not_found("No runtime capture %s for this scan" % capture_id)
    try:
        found = state.storage().load_dynamic_session(int(capture_id), scan_id=scan_id)
    except ValueError as exc:
        raise bad_request("The archived runtime capture could not be loaded: %s" % exc)
    if found is None:
        raise not_found("No runtime capture %s" % capture_id)
    return found

