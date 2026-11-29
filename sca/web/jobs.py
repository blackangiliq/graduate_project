"""Background jobs of the web interface: a scan, a learning run, a key test, an AI audit.

A job runs in its own daemon thread. While it runs it collects events (what it is doing,
what it found) and a progress fraction; the client polls GET /api/jobs/<id>?after=<n> and
receives the events it has not seen yet. A cancel request sets a flag: the job's progress
callback raises JobCancelled the next time it is called, so a scan stops between two steps.

JobCancelled derives from BaseException on purpose: the pipeline guards many optional
stages with `except Exception`, which must not swallow a cancellation.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional

MAX_JOBS = 60             # finished jobs are forgotten, oldest first, beyond this number
MAX_RUNNING = 4           # jobs that may run at the same time
MAX_EVENTS = 4000         # events kept per job (a "file" event replaces the previous one)
KINDS = ("scan", "learn", "bootstrap", "audit", "runtime", "keys", "endpoints")


class JobCancelled(BaseException):
    """Raised inside a job when the user asked to stop it."""


class Busy(RuntimeError):
    """Too many jobs are running."""


def json_safe(value: Any, depth: int = 0) -> Any:
    """A value that json.dumps accepts: containers are copied, anything else becomes text."""
    if depth > 40:
        return str(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): json_safe(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(v, depth + 1) for v in value]
    return str(value)


class Job:
    def __init__(self, job_id: str, kind: str) -> None:
        self.id = job_id
        self.kind = kind
        self.state = "running"
        self.progress = 0.0
        self.message = ""
        self.result: Optional[Dict[str, Any]] = None
        self.error: Optional[str] = None
        self.started = time.time()
        self.finished: Optional[float] = None
        self._events: List[Dict[str, Any]] = []
        self._counter = -1
        self._lock = threading.Lock()
        self._cancel = threading.Event()

    # ------------------------------------------------------------------ inside the job
    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def check(self) -> None:
        """Stop here if the user asked to cancel the job."""
        if self._cancel.is_set():
            raise JobCancelled()

    def event(self, kind: str, text: str = "", *, template: Optional[str] = None,
              args: Any = None, data: Optional[Dict[str, Any]] = None,
              **extra: Any) -> None:
        item: Dict[str, Any] = {"kind": kind, "text": str(text)}
        if template is not None:
            item["template"] = template
            item["args"] = json_safe(list(args or ()))
        item["data"] = json_safe(data or {})
        for key, value in extra.items():
            item[key] = json_safe(value)
        with self._lock:
            # the file being read changes many times a second: keep only the latest one
            if kind == "file" and self._events and self._events[-1]["kind"] == "file":
                self._events.pop()
            self._counter += 1
            item["i"] = self._counter
            self._events.append(item)
            if len(self._events) > MAX_EVENTS:
                del self._events[:len(self._events) - MAX_EVENTS]
            if text:
                self.message = str(text)

    def set_progress(self, fraction: float) -> None:
        try:
            value = float(fraction)
        except (TypeError, ValueError):
            return
        self.progress = max(self.progress, min(1.0, max(0.0, value)))

    # ------------------------------------------------------------------ outside
    def cancel(self) -> None:
        self._cancel.set()

    def snapshot(self, after: int = -1) -> Dict[str, Any]:
        with self._lock:
            events = [dict(e) for e in self._events if e["i"] > after]
        return {"job": self.id, "kind": self.kind, "state": self.state,
                "progress": round(self.progress, 4), "message": self.message,
                "events": events, "result": self.result, "error": self.error,
                "cancel_requested": self._cancel.is_set()}


class JobManager:
    def __init__(self, random_ids: bool = False) -> None:
        self._jobs: "OrderedDict[str, Job]" = OrderedDict()
        self._lock = threading.Lock()
        self._next = 0
        self._random = random_ids

    def _new_id(self) -> str:
        if self._random:                 # hosted: one user cannot guess another's job
            return "j" + secrets.token_hex(8)
        self._next += 1
        return "j%d" % self._next

    def running(self, kind: Optional[str] = None) -> List[Job]:
        with self._lock:
            return [j for j in self._jobs.values() if j.state == "running"
                    and (kind is None or j.kind == kind)]

    def start(self, kind: str, work: Callable[[Job], Optional[Dict[str, Any]]],
              *, error_text: Callable[[BaseException], str] = str) -> Job:
        """Run work(job) in a thread. Its return value becomes the job's result; an
        exception makes the job fail with error_text(exception) as its error."""
        with self._lock:
            if sum(1 for j in self._jobs.values() if j.state == "running") >= MAX_RUNNING:
                raise Busy("Too many tasks are running. Wait for one to finish.")
            job = Job(self._new_id(), kind)
            self._jobs[job.id] = job
            self._forget_old()

        def run() -> None:
            try:
                result = work(job)
                job.result = json_safe(result) if result is not None else None
                job.progress = 1.0
                job.state = "done"
            except JobCancelled:
                job.state = "cancelled"
                job.error = "Cancelled."
            except BaseException as exc:          # noqa: BLE001 - reported to the client
                job.state = "failed"
                try:
                    job.error = error_text(exc)
                except Exception:                 # noqa: BLE001
                    job.error = "The task failed."
            finally:
                job.finished = time.time()

        threading.Thread(target=run, name="sca-job-" + job.id, daemon=True).start()
        return job

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def _forget_old(self) -> None:
        while len(self._jobs) > MAX_JOBS:
            oldest = next((k for k, j in self._jobs.items() if j.state != "running"), None)
            if oldest is None:
                return
            del self._jobs[oldest]
