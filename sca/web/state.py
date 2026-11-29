"""What the web server keeps in memory: scan results, pending hosted uploads, the AI
settings of this session, the AI audit sessions and the runtime captures imported in
hosted mode."""
from __future__ import annotations

import os
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..models import ScanResult
from .jobs import JobManager

MAX_RESULTS = 20
MAX_FILE_SETS = 3             # source files kept for the AI auditor and rule try-outs
MAX_PENDING_UPLOADS = 8       # hosted mode: uploads waiting for their scan
MAX_PENDING_BYTES = 256 << 20
UPLOAD_TTL = 3600.0


class NotFound(LookupError):
    pass


@dataclass
class Entry:
    sid: str
    result: ScanResult
    options: Dict[str, Any] = field(default_factory=dict)
    lock: threading.RLock = field(default_factory=threading.RLock)
    runtime: List[Dict[str, Any]] = field(default_factory=list)     # hosted imports
    touched: float = field(default_factory=time.time)


class Results:
    """The last MAX_RESULTS scan results, by sid: "h<id>" for a scan in the history,
    "m<n>" for one kept only in memory. A saved scan is loaded from the history on first
    use (load is a callable id -> ScanResult | None, or None in hosted mode)."""

    def __init__(self, load=None, random_ids: bool = False) -> None:
        self._items: "OrderedDict[str, Entry]" = OrderedDict()
        self._lock = threading.Lock()
        self._next = 0
        self._load = load
        self._random = random_ids
        self._files: "OrderedDict[str, list]" = OrderedDict()

    def add(self, result: ScanResult, options: Optional[Dict[str, Any]] = None) -> Entry:
        with self._lock:
            if result.scan_id is not None:
                sid = "h%d" % result.scan_id
            elif self._random:           # hosted: one user cannot guess another's result
                sid = "m" + secrets.token_hex(8)
            else:
                self._next += 1
                sid = "m%d" % self._next
            entry = Entry(sid, result, dict(options or {}))
            self._items[sid] = entry
            self._trim()
            return entry

    def alias(self, entry: Entry) -> None:
        """A memory scan that has been saved since (a runtime capture saves it) is also
        reachable under its history sid."""
        if entry.result.scan_id is None:
            return
        with self._lock:
            self._items.setdefault("h%d" % entry.result.scan_id, entry)

    def get(self, sid: str) -> Entry:
        with self._lock:
            entry = self._items.get(sid)
            if entry is not None:
                self._items.move_to_end(sid)
                entry.touched = time.time()
                return entry
        if not (sid.startswith("h") and sid[1:].isdigit()) or self._load is None:
            raise NotFound("No scan %s" % sid)
        result = self._load(int(sid[1:]))
        if result is None:
            raise NotFound("No scan %s" % sid)
        with self._lock:
            entry = self._items.get(sid)
            if entry is None:
                entry = Entry(sid, result)
                self._items[sid] = entry
                self._trim()
            return entry

    def drop_saved(self, scan_id: int) -> None:
        with self._lock:
            for sid in [s for s, e in self._items.items()
                        if s == "h%d" % scan_id or e.result.scan_id == scan_id]:
                del self._items[sid]
                self._files.pop(sid, None)

    def files(self, entry: Entry, load) -> list:
        """The SourceFile list of a scan (read again from disk once, then cached)."""
        with self._lock:
            cached = self._files.get(entry.sid)
            if cached is not None:
                self._files.move_to_end(entry.sid)
                return cached
        files = load()
        with self._lock:
            self._files[entry.sid] = files
            while len(self._files) > MAX_FILE_SETS:
                self._files.popitem(last=False)
        return files

    def _trim(self) -> None:
        while len(self._items) > MAX_RESULTS:
            sid, _ = self._items.popitem(last=False)
            self._files.pop(sid, None)


@dataclass
class Upload:
    """Hosted mode: an uploaded file (or split set) held in memory until it is scanned."""
    id: str
    files: List[Tuple[str, bytes]] = field(default_factory=list)
    created: float = field(default_factory=time.time)

    @property
    def size(self) -> int:
        return sum(len(data) for _, data in self.files)


class Uploads:
    def __init__(self) -> None:
        self._items: "OrderedDict[str, Upload]" = OrderedDict()
        self._lock = threading.Lock()

    def add(self, set_id: Optional[str], name: str, data: bytes, *, set_limit: int) -> Upload:
        with self._lock:
            self._expire()
            upload = self._items.get(set_id) if set_id else None
            if upload is None:
                upload = Upload(set_id or secrets.token_hex(8))
                self._items[upload.id] = upload
            files = [(n, d) for n, d in upload.files if n.casefold() != name.casefold()]
            if sum(len(d) for _, d in files) + len(data) > set_limit:
                raise ValueError("The selected APKs exceed the combined size limit.")
            upload.files = files + [(name, data)]
            while (len(self._items) > MAX_PENDING_UPLOADS or
                   sum(u.size for u in self._items.values()) > MAX_PENDING_BYTES) \
                    and len(self._items) > 1:
                self._items.popitem(last=False)
            return upload

    def peek(self, upload_id: str) -> Optional[Upload]:
        with self._lock:
            self._expire()
            return self._items.get(upload_id)

    def take(self, upload_id: str) -> Optional[Upload]:
        with self._lock:
            self._expire()
            return self._items.pop(upload_id, None)

    def _expire(self) -> None:
        now = time.time()
        for key in [k for k, u in self._items.items() if now - u.created > UPLOAD_TTL]:
            del self._items[key]


class AuditSessions:
    def __init__(self, random_ids: bool = False) -> None:
        self._items: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._lock = threading.Lock()
        self._next = 0
        self._random = random_ids

    def add(self, sid: str, session: Any) -> str:
        with self._lock:
            if self._random:
                key = "a" + secrets.token_hex(8)
            else:
                self._next += 1
                key = "a%d" % self._next
            self._items[key] = {"sid": sid, "session": session, "busy": False,
                                "lock": threading.Lock()}
            while len(self._items) > 20:
                self._items.popitem(last=False)
            return key

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._items.get(key)


class AppState:
    """Everything one running server shares between its requests."""

    def __init__(self, *, hosted: Optional[bool] = None, local_view: bool = True) -> None:
        self.hosted = os.environ.get("SCA_HOSTED") == "1" if hosted is None else hosted
        # SCA_WEB_TOKEN fixes the token for front-end development (npm run dev); otherwise
        # a new random token is made at every start
        fixed = os.environ.get("SCA_WEB_TOKEN", "")
        self.token = fixed if len(fixed) >= 16 and not self.hosted else secrets.token_urlsafe(32)
        self.local_view = local_view and not self.hosted   # read original files from disk
        self.jobs = JobManager(random_ids=self.hosted)
        self._storage = None
        self._storage_lock = threading.Lock()
        self.results = Results(None if self.hosted else (lambda i: self.storage().load_scan(i)),
                               random_ids=self.hosted)
        self.uploads = Uploads()
        self.audits = AuditSessions(random_ids=self.hosted)
        self.ai_override = None          # an LLMConfig set with PUT /api/ai/config save=false
        self.ai_lock = threading.Lock()
        self.cache: Dict[str, Tuple[float, Any]] = {}
        self.cache_lock = threading.Lock()

    def storage(self):
        with self._storage_lock:
            if self._storage is None:
                from ..storage import Storage
                self._storage = Storage()
            return self._storage

    def cached(self, key: str, ttl: float, compute):
        now = time.time()
        with self.cache_lock:
            hit = self.cache.get(key)
            if hit is not None and now - hit[0] < ttl:
                return hit[1]
        value = compute()
        with self.cache_lock:
            self.cache[key] = (now, value)
        return value

    def forget(self, key: str) -> None:
        with self.cache_lock:
            self.cache.pop(key, None)

    def ai_config(self):
        """The AI settings in use: those set for this session, else the saved ones."""
        from ..ai.providers import load_config
        with self.ai_lock:
            override = self.ai_override
        return override if override is not None else load_config()
