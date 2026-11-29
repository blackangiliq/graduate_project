"""Scans, jobs and everything about one scan result: summary, findings, review, app facts,
inventory, files and reports."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from . import options, views
from .jobs import Busy, Job
from .routes import (LANGS, Reply, Request, bad_request, conflict, failed,
                     need, not_found, route)
from .state import Entry

REPORTS = {"html": ("sca-report.html", "text/html; charset=utf-8"),
           "json": ("sca-report.json", "application/json"),
           "sarif": ("sca-report.sarif", "application/json"),
           "pdf": ("sca-report.pdf", "application/pdf")}


def entry_of(request: Request) -> Entry:
    return request.state.results.get(request.params["sid"])


def start_job(request: Request, kind: str, work, error_text=None) -> Job:
    try:
        return request.state.jobs.start(kind, work, **({"error_text": error_text}
                                                        if error_text else {}))
    except Busy as exc:
        raise conflict(str(exc))


def progress_event(job: Job, message: Any, fraction: float) -> None:
    """A progress callback of the pipeline (sca.pipeline.Message, fraction) as job events."""
    job.check()
    job.set_progress(fraction)
    kind = getattr(message, "kind", "step")
    template = getattr(message, "template", None)
    job.event(kind if kind in ("step", "result", "file") else "step", str(message),
              template=template if template is not None else str(message),
              args=getattr(message, "args", ()), text_ar=views.message_ar(message))


def scan_error(state):
    def text(exc: BaseException) -> str:
        from .. import splitinput
        from ..flutter import AppError
        from ..sourcearchive import ArchiveError
        from ..ui import hosted
        if isinstance(exc, hosted.HostedBusy):
            return "The scanner is busy. Try again when the current scan finishes."
        if isinstance(exc, hosted.HostedInputError):
            return str(exc)
        if isinstance(exc, splitinput.SplitInputError):
            return str(exc)
        if isinstance(exc, ArchiveError):
            return "The source ZIP cannot be read: %s" % exc
        if isinstance(exc, AppError):
            return "The app file cannot be read: %s" % exc
        if isinstance(exc, FileNotFoundError) and not state.hosted:
            return "This path does not exist: %s" % exc
        return "The scan failed." if state.hosted else "The scan failed: %s" % exc
    return text


# ------------------------------------------------------------------ scans and jobs
@route("POST", "/api/scans")
def start_scan(request: Request) -> Dict[str, Any]:
    from ..flutter import APP_SUFFIXES, is_app_package
    state = request.state
    data = request.json()
    target = need(data, "target", str, default="").strip().strip('"')
    lang = data.get("lang") or "en"
    if lang not in LANGS:
        raise bad_request("lang must be en or ar")
    chosen = options.values(state, data.get("options") or {})
    save = options.optional_bool(data, "save")
    save = chosen["save_scan"] if save is None else save
    if state.hosted:
        save = False
    if not target:
        raise bad_request("Choose a source ZIP or an Android app package." if state.hosted else
                          "Choose a project folder, source ZIP or Android app package first.")
    scan_options = options.scan_options(state, chosen, lang=lang, save=save)
    upload_id = path = None
    if state.hosted:
        if target.startswith("upload:"):
            upload_id = target[7:]
            if state.uploads.peek(upload_id) is None:
                raise not_found("The upload is no longer available. Upload the file again.")
        else:
            from .api_core import hosted_path
            hosted_path(target)                 # forbidden outside SCA_SCAN_ROOT
    else:
        path = Path(target).expanduser()
        if not path.exists():
            raise bad_request("This path does not exist: %s" % target)
        if path.is_file() and path.suffix.lower() in APP_SUFFIXES and not is_app_package(path):
            raise bad_request("This file is not a readable app package (it is not a ZIP "
                              "archive): %s" % target)

    def work(job: Job) -> Dict[str, Any]:
        from ..pipeline import run_scan
        from ..ui import hosted

        def progress(message: Any, fraction: float) -> None:
            progress_event(job, message, fraction)

        job.event("step", "Starting", template="Starting", args=(), text_ar=views.tr("Starting"))
        if state.hosted:
            if upload_id is not None:
                held = state.uploads.take(upload_id)
                if held is None:
                    raise hosted.HostedInputError("Choose a source ZIP or an Android app package.")
                items = [(name, memoryview(blob)) for name, blob in held.files]
                result = hosted.scan_uploads(items, scan_options, progress)
            else:
                result = hosted.scan_path(target, scan_options, progress)
        else:
            result = run_scan(str(path), scan_options, progress, state.storage())
        entry = state.results.add(result, options.recorded(chosen, lang, save))
        job.event("result", "Ready: %s" % entry.sid, data={"sid": entry.sid})
        return {"sid": entry.sid, "saved": result.scan_id is not None,
                "scan_id": result.scan_id}

    job = start_job(request, "scan", work, scan_error(state))
    return {"job": job.id}


@route("GET", "/api/jobs/<job>")
def job_state(request: Request) -> Dict[str, Any]:
    job = request.state.jobs.get(request.params["job"])
    if job is None:
        raise not_found("No job %s" % request.params["job"])
    return job.snapshot(request.int_q("after", -1, -1, 10 ** 12))


@route("POST", "/api/jobs/<job>/cancel")
def job_cancel(request: Request) -> Dict[str, Any]:
    job = request.state.jobs.get(request.params["job"])
    if job is None:
        raise not_found("No job %s" % request.params["job"])
    job.cancel()
    return {"ok": True, "state": job.state}


# ------------------------------------------------------------------ results
@route("GET", "/api/scans/<sid>")
def scan_summary(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    with entry.lock:
        return views.summary(entry.sid, entry.result, lang=request.lang(),
                             options=entry.options)


@route("GET", "/api/scans/<sid>/findings")
def findings(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    lang = request.lang()
    with entry.lock:
        result = entry.result
        return {"findings": [views.finding_row(result, i, lang)
                             for i in range(len(result.findings))],
                "total": len(result.findings)}


def _index(request: Request, entry: Entry) -> int:
    text = request.params["n"]
    if not text.isdigit() or int(text) >= len(entry.result.findings):
        raise not_found("No finding %s" % text)
    return int(text)


@route("GET", "/api/scans/<sid>/findings/<n>")
def finding(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    with entry.lock:
        return views.finding_detail(entry.result, _index(request, entry), lang=request.lang(),
                                    local_view=request.state.local_view)


@route("POST", "/api/scans/<sid>/findings/<n>/review", local=True)
def review(request: Request) -> Dict[str, Any]:
    from ..review import VERDICTS, review as apply_review
    entry = entry_of(request)
    verdict = request.json().get("verdict")
    if verdict not in VERDICTS:
        raise bad_request("verdict must be tp, fp or clear")
    with entry.lock:
        index = _index(request, entry)
        apply_review(entry.result, index, verdict, request.state.storage())
        result = entry.result
        return {"finding": views.finding_row(result, index, request.lang()),
                "score": result.score, "grade": result.grade, "counts": result.counts(),
                "status": {s: result.status_count(s) for s in views.STATUSES},
                "tiers": {"confirmed": sum(1 for f in result.open_findings
                                           if f.tier == "confirmed"),
                          "probable": sum(1 for f in result.open_findings
                                          if f.tier != "confirmed")}}


@route("GET", "/api/scans/<sid>/app")
def app_facts(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    with entry.lock:
        return views.app_view(entry.result)


@route("GET", "/api/scans/<sid>/inventory")
def inventory(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    with entry.lock:
        view = views.inventory_view(entry.result, local_view=request.state.local_view)
    if view is None:
        return {"present": False, "endpoints": [], "hosts": [], "keys": [], "calls": [],
                "paths": [], "config": [], "env": [], "alerts": [], "firebase": None,
                "warnings": [], "summary": {}}
    view["present"] = True
    view["key_checks"] = not request.state.hosted
    view["active_key_jobs"] = [job.id for job in request.state.jobs.running("keys")
                               if getattr(job, "key_scan_id", None) == entry.sid]
    return view


@route("GET", "/api/scans/<sid>/inventory/download")
def inventory_download(request: Request) -> Reply:
    view = inventory(request)
    return Reply.attachment(json.dumps(view, indent=2, ensure_ascii=False),
                            "api-inventory.json", "application/json")


# ------------------------------------------------------------------ files
@route("GET", "/api/scans/<sid>/files")
def files(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    with entry.lock:
        listed = views.file_list(entry.result)
    return {"files": listed, "previews": bool(listed),
            "partial": any(f["available"] < f["lines"] for f in listed),
            "original_files": request.state.local_view}


def _path(request: Request, entry: Entry) -> str:
    path = request.q("path")
    if not path or path not in entry.result.decoded_files:
        raise not_found("This file is not in the scan's previews.")
    return path


@route("GET", "/api/scans/<sid>/files/content")
def file_content(request: Request):
    if request.q("download") in ("1", "true"):
        return file_download(request)
    entry = entry_of(request)
    with entry.lock:
        path = _path(request, entry)
        start = request.int_q("start", 1, 1, 10 ** 9)
        end = request.int_q("end", start + 399, 1, 10 ** 9)
        content = views.file_content(entry.result, path, start, end,
                                     local_view=request.state.local_view)
    if content is None:
        raise not_found("This file is not in the scan's previews.")
    return content


@route("GET", "/api/scans/<sid>/files/download")
def file_download(request: Request) -> Reply:
    entry = entry_of(request)
    with entry.lock:
        path = _path(request, entry)
        text = views.full_file(entry.result, path, request.state.local_view)
    if text is None:
        raise not_found("This file is not in the scan's previews.")
    return Reply.attachment(text, Path(path).name or "file.txt", "text/plain; charset=utf-8")


# ------------------------------------------------------------------ reports
@route("GET", "/api/scans/<sid>/report/<fmt>")
def report(request: Request) -> Reply:
    from ..presentation import view_result
    fmt = request.params["fmt"]
    if fmt not in REPORTS:
        raise not_found("Reports: html, json, sarif or pdf")
    entry = entry_of(request)
    with entry.lock:
        view = view_result(entry.result)
    name, content_type = REPORTS[fmt]
    if fmt == "html":
        from ..report.html_report import render_html
        body: Any = render_html(view)
    elif fmt == "json":
        body = json.dumps(view.to_dict(), indent=2, ensure_ascii=False)
    elif fmt == "sarif":
        from ..report.sarif import to_sarif
        body = json.dumps(to_sarif(view), indent=2, ensure_ascii=False)
    else:
        try:
            from ..report.pdf_report import render_pdf
            body = render_pdf(view)
        except Exception as exc:        # noqa: BLE001 - shown as "PDF unavailable"
            raise failed("PDF unavailable." if request.state.hosted
                         else "PDF unavailable: %s" % exc)
    return Reply.attachment(body, name, content_type)
