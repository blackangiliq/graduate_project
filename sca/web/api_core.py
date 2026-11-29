"""Meta, scan settings, guide, images, the scan target (detect, browse, upload) and the
history of the JSON API."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Optional

from .. import __version__
from . import guide, options, views
from .routes import Reply, Request, bad_request, failed, forbidden, need, not_found, route

SET_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
LOCAL_UPLOAD_LIMIT = 200 << 20


def _upload_limit(state) -> int:
    from ..sourcearchive import MAX_EXPANDED_BYTES
    return MAX_EXPANDED_BYTES if state.hosted else LOCAL_UPLOAD_LIMIT


def features(state) -> Dict[str, bool]:
    local = not state.hosted
    from ..ui import hosted
    return {"rules": local, "learning": local, "history": local, "ai": local,
            "audit": local, "key_checks": local, "runtime": local,
            "runtime_import": True, "reviews": local,
            "native_dialogs": local and _tk_available(state),
            "server_paths": state.hosted and hosted.server_root() is not None,
            "uploads": True, "samples": local, "original_files": state.local_view}


def _tk_available(state) -> bool:
    def compute() -> bool:
        try:
            import tkinter  # noqa: F401
            return True
        except Exception:        # noqa: BLE001
            return False
    return state.cached("tk", 3600, compute)


def ai_summary(state) -> Dict[str, Any]:
    if state.hosted:
        return {"configured": False, "label": "", "local": True}
    from ..ai.providers import PRESETS, make_client
    config = state.ai_config()
    client = make_client(config)
    kind = PRESETS.get(config.preset, PRESETS["custom"])["kind"]
    return {"configured": bool(config.api_key) or kind == "ollama" or client.is_local,
            "label": client.label, "local": bool(client.is_local), "preset": config.preset}


# ------------------------------------------------------------------ meta
@route("GET", "/api/health", public=True)
def health(request: Request) -> Dict[str, Any]:
    """For the container health check: no token, no data."""
    return {"ok": True}


@route("GET", "/api/meta")
def meta(request: Request) -> Dict[str, Any]:
    from .. import rulebook
    state = request.state
    counts = rulebook.summary()
    origins = counts["by_origin"]
    from ..sourcearchive import MAX_EXPANDED_BYTES
    from ..ui import hosted
    out = {
        "version": __version__, "hosted": state.hosted, "features": features(state),
        "capabilities": options.capabilities(state), "ai": ai_summary(state),
        "rules": {"total": counts["total"], "enabled": counts["enabled"],
                  "builtin": origins["builtin"]["total"],
                  "imported": origins["imported"]["total"],
                  "learned": origins["learned"]["total"], "custom": origins["custom"]["total"],
                  "pattern": counts["pattern"], "secret": counts["secret"],
                  "edited": counts["edited"], "exclusions": counts["exclusions"],
                  "by_origin": origins},
        "facts": guide.facts(), "languages": guide.language_table(), "apps": guide.app_card(),
        "samples": [] if state.hosted else guide.samples(),
        "labs": [] if state.hosted else guide.labs(),
        "upload_suffixes": list(hosted.UPLOAD_SUFFIXES),
        "limits": {"json_bytes": 4 << 20,
                   "upload_bytes": (hosted.MAX_UPLOAD_MIB << 20) if state.hosted
                   else LOCAL_UPLOAD_LIMIT,
                   "set_bytes": MAX_EXPANDED_BYTES if state.hosted else LOCAL_UPLOAD_LIMIT,
                   "runtime_import_bytes": 64 << 20},
        "skip_intro": state.hosted or os.environ.get("SCA_SKIP_INTRO") == "1",
    }
    if not state.hosted:
        out["storage"] = str(Path(state.storage().path).resolve())
    return out


@route("GET", "/api/scan-options")
def scan_options(request: Request):
    return options.describe(request.state)


@route("GET", "/api/i18n/ar")
def arabic(request: Request) -> Dict[str, Any]:
    from ..ui.i18n import AR
    return {"AR": AR}


# ------------------------------------------------------------------ guide and images
@route("GET", "/api/guide")
def guide_index(request: Request):
    return guide.index()


@route("GET", "/api/guide/<page>")
def guide_page(request: Request) -> Dict[str, Any]:
    text = guide.page(request.params["page"], request.lang())
    if text is None:
        raise not_found("No guide page %s" % request.params["page"])
    return {"id": request.params["page"], "markdown": text}


@route("GET", "/api/images/<name>", public=True)
def image(request: Request) -> Reply:
    path = guide.image_path(request.params["name"])
    if path is None:
        raise not_found("No such image.")
    return Reply(path.read_bytes(), guide.IMAGE_TYPES[path.suffix.lower()],
                 headers={"Cache-Control": "public, max-age=3600"})


# ------------------------------------------------------------------ the target
def _previous(state, target: str) -> Optional[Dict[str, Any]]:
    try:
        storage = state.storage()
        previous = storage.latest_scan_for_target(target)
        if not previous:
            return None
        rows = storage.list_scans(200, search=Path(target).name or target)
        row = next((r for r in rows if r["id"] == previous["id"]), {})
        return {"sid": "h%d" % previous["id"], "id": previous["id"],
                "target": previous["target"], "started_at": previous["started_at"],
                "score": row.get("score"), "grade": row.get("grade")}
    except Exception:                # noqa: BLE001 - a hint, never an error
        return None


def hosted_path(text: str) -> Path:
    """A path inside SCA_SCAN_ROOT (hosted mode), checked as hosted.scan_path checks it."""
    from ..ui import hosted
    root = hosted.server_root()
    location = Path(text)
    if root is None:
        raise forbidden("Server paths are not available on this service.")
    if ".." in location.parts or not text.strip():
        raise forbidden("Choose a path inside the server project directory.")
    if location.is_absolute():
        if not location.is_relative_to(root):
            raise forbidden("Choose a path inside the server project directory.")
        location = location.relative_to(root)
    elif location.anchor:
        raise forbidden("Choose a path inside the server project directory.")
    target = root
    for part in location.parts:
        target = target / part
        try:
            hosted._safe_stat(target)
        except (OSError, hosted.HostedInputError):
            raise forbidden("The server path cannot be read.")
    return target


@route("POST", "/api/detect")
def detect(request: Request) -> Dict[str, Any]:
    from .. import splitinput
    from ..stack import detect as detect_stack
    from ..walker import strip_bidi
    state = request.state
    text = need(request.json(), "path", str, required=True).strip().strip('"')
    if not text:
        raise bad_request("path is required")
    if state.hosted and text.startswith("upload:"):
        upload = state.uploads.peek(text[7:])
        if upload is None:
            raise not_found("The upload is no longer available. Upload the file again.")
        names = [name for name, _ in upload.files]
        kind = "app" if len(names) > 1 or not names[0].lower().endswith(".zip") else "file"
        return {"path": text, "exists": True, "kind": kind, "note": "", "note_ar": "",
                "stack": {"stacks": [], "languages": {}, "manifests": [], "files": len(names),
                          "truncated": False},
                "split_apks": names if len(names) > 1 else [], "previous": None}
    path = hosted_path(text) if state.hosted else Path(text).expanduser()
    shown = text if state.hosted else str(path)
    exists = path.exists()
    stack = detect_stack(str(path)) if exists else {
        "kind": "missing", "stacks": [], "languages": {}, "manifests": [], "files": 0,
        "truncated": False}
    kind = stack.get("kind") or ("folder" if path.is_dir() else "missing")
    if kind not in ("folder", "app", "file", "missing"):
        kind = "folder" if path.is_dir() else "file"
    note = views.target_note(str(path)) if exists else ""
    out: Dict[str, Any] = {"path": shown, "exists": exists, "kind": kind, "note": note,
                           "note_ar": views.tr(note) if note else "", "stack": stack,
                           "split_apks": [], "previous": None}
    try:
        if path.is_dir():
            out["split_apks"] = [strip_bidi(p.name) for p in splitinput.folder_apks(path)]
        elif path.is_file() and path.name.lower() in ("base.apk", "base-master.apk"):
            siblings = splitinput.folder_apks(path.parent)
            if len(siblings) > 1:
                out["adjacent_apks"] = [strip_bidi(p.name) for p in siblings]
                out["adjacent_folder"] = str(path.parent) if not state.hosted else ""
    except (ValueError, OSError) as exc:
        out["split_error"] = str(exc)
    if not state.hosted and exists:
        out["previous"] = _previous(state, str(path))
    return out


DIALOG = ("import tkinter as tk\nfrom tkinter import filedialog\nroot = tk.Tk()\n"
          "root.withdraw()\nroot.attributes('-topmost', True)\nprint(filedialog.%s or '')")


def run_dialog(call: str) -> str:
    """app.run_dialog: the dialog of the operating system in a separate process."""
    try:
        out = subprocess.run([sys.executable, "-c", DIALOG % call], capture_output=True,
                             encoding="utf-8", errors="replace", timeout=600,
                             env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return ""


@route("POST", "/api/browse", local=True)
def browse(request: Request) -> Dict[str, Any]:
    from ..ui import hosted
    kind = request.json().get("kind", "folder")
    if kind == "folder":
        chosen = run_dialog("askdirectory(title='Choose the project folder')")
    elif kind == "file":
        patterns = " ".join("*" + suffix for suffix in hosted.UPLOAD_SUFFIXES)
        chosen = run_dialog("askopenfilename(title='Choose a source ZIP or an Android app', "
                            "filetypes=[('Source ZIP or Android app', %r), ('All files', "
                            "'*.*')])" % patterns)
    else:
        raise bad_request("kind must be folder or file")
    return {"path": chosen or None}


# ------------------------------------------------------------------ uploads
def _write_atomic(folder: Path, path: Path, data: bytes) -> None:
    partial = None
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder, suffix=".part", delete=False) as staging:
            partial = Path(staging.name)
            staging.write(data)
        os.replace(partial, path)
        partial = None
    finally:
        if partial is not None:
            try:
                partial.unlink(missing_ok=True)
            except OSError:
                pass


@route("POST", "/api/upload", body="raw", limit=_upload_limit)
def upload(request: Request) -> Dict[str, Any]:
    from ..storage import data_dir
    from ..ui import hosted
    from ..walker import strip_bidi
    state = request.state
    name = strip_bidi(request.q("name").replace("\\", "/"))
    original = PurePosixPath(name).name
    set_id = request.q("set") or None
    data = request.raw or b""
    if not original:
        raise bad_request("name is required")
    if not data:
        raise bad_request("The file is empty.")
    if set_id == "new":
        import secrets
        set_id = secrets.token_hex(8)
    if set_id is not None and not SET_ID.fullmatch(set_id):
        raise bad_request("set must be letters, digits, '-' or '_'")
    suffix = PurePosixPath(original).suffix.lower()
    if set_id is not None:
        if suffix != ".apk":
            raise bad_request("A split set holds .apk files only.")
    elif suffix not in hosted.UPLOAD_SUFFIXES:
        raise bad_request("Choose a source ZIP or an Android app package.")
    if suffix == ".zip" and not zipfile.is_zipfile(BytesIO(data)):
        raise bad_request("This file is not a readable source ZIP: %s" % original)
    if suffix != ".zip" and not views.is_zip_data(data):
        raise bad_request("This file is not a readable app package (it is not a ZIP "
                          "archive): %s" % original)
    stem = hosted.UPLOAD_NAME.sub("_", PurePosixPath(original).stem).strip("._")[:60] or "app"

    if state.hosted:
        if set_id is None and len(data) > hosted.MAX_UPLOAD_MIB << 20:
            raise bad_request("Choose a file between 1 byte and %d MiB." % hosted.MAX_UPLOAD_MIB)
        try:
            held = state.uploads.add(set_id, stem + suffix, data, set_limit=_upload_limit(state))
        except ValueError as exc:
            raise bad_request(str(exc))
        return {"path": "upload:" + held.id, "name": original, "size": len(data),
                "set": set_id, "files": [n for n, _ in held.files], "total": held.size}

    folder = data_dir() / "uploads"
    if set_id is not None:
        folder = folder / "sets" / set_id
        path = folder / (stem + suffix)
        existing = sum(p.stat().st_size for p in folder.glob("*.apk")
                       if p.is_file() and p.name != path.name) if folder.is_dir() else 0
        if existing + len(data) > LOCAL_UPLOAD_LIMIT:
            raise bad_request("The selected APKs exceed the combined size limit.")
        try:
            _write_atomic(folder, path, data)
        except OSError as exc:
            raise failed("The upload could not be saved: %s" % exc)
        files = sorted(p.name for p in folder.glob("*.apk") if p.is_file())
        return {"path": str(folder), "name": original, "size": len(data), "set": set_id,
                "files": files, "file": str(path)}
    digest = hashlib.sha256(data).hexdigest()[:12]
    kept = sorted(p for p in folder.glob("%s-*%s" % (digest, suffix))
                  if p.is_file() and p.suffix == suffix) if folder.is_dir() else []
    if kept:                       # uploaded before, perhaps under another name
        return {"path": str(kept[0]), "name": original, "size": len(data), "set": None}
    path = folder / ("%s-%s%s" % (digest, stem, suffix))
    try:
        _write_atomic(folder, path, data)
    except OSError as exc:
        raise failed("The upload could not be saved: %s" % exc)
    return {"path": str(path), "name": original, "size": len(data), "set": None}


# ------------------------------------------------------------------ history
@route("GET", "/api/history", local=True)
def history(request: Request) -> Dict[str, Any]:
    storage = request.state.storage()
    search = request.q("search").strip()
    limit = request.int_q("limit", 25, 1, 200)
    offset = request.int_q("offset", 0, 0, 10 ** 9)
    total = storage.count_scans(search)
    items = []
    for row in storage.list_scans(limit, search=search, offset=offset):
        items.append({"sid": "h%d" % row["id"], "id": row["id"], "target": row["target"],
                      "started_at": row["started_at"],
                      "duration_seconds": row["duration_seconds"], "score": row["score"],
                      "grade": row["grade"], "files": row["files_scanned"],
                      "lines": row["lines_scanned"],
                      "counts": {s: row[s] for s in ("critical", "high", "medium", "low", "info")}})
    return {"total": total, "items": items, "offset": offset, "limit": limit,
            "storage": str(Path(storage.path).resolve())}


@route("GET", "/api/history/scores", local=True)
def history_scores(request: Request) -> Dict[str, Any]:
    target = request.q("target")
    if not target:
        raise bad_request("target is required")
    return {"points": request.state.storage().project_scores(target)}


@route("DELETE", "/api/history/<scan_id>", local=True, body="none")
def history_delete(request: Request) -> Dict[str, Any]:
    text = request.params["scan_id"]
    scan_id = int(text[1:]) if text.startswith("h") and text[1:].isdigit() else (
        int(text) if text.isdigit() else None)
    if scan_id is None:
        raise bad_request("A scan id is a number")
    request.state.storage().delete_scan(scan_id)      # deleting a missing scan is not an error
    request.state.results.drop_saved(scan_id)
    return {"ok": True, "deleted": scan_id}
