"""The AI settings and the AI auditor of the JSON API (local mode only)."""
from __future__ import annotations

import hashlib
import os
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from .api_scans import start_job
from .jobs import Job, json_safe
from .routes import LANGS, ApiError, Request, bad_request, conflict, need, not_found, route

CHECK_TIMEOUT = 10


def _config_view(state, config, *, check: bool) -> Dict[str, Any]:
    from ..ai.llm import DEFAULT_MODEL
    from ..ai.providers import PRESETS, env_file, make_client
    preset = config.preset if config.preset in PRESETS else "custom"
    base_url = config.base_url or PRESETS[preset]["base_url"]
    model = config.model or (DEFAULT_MODEL if preset == "ollama" else "")
    client = make_client(config)
    status: Dict[str, Any] = {"ok": None, "message": "not checked"}
    if check:
        status = _status(state, preset, base_url, config.api_key, model)
    with state.ai_lock:
        session_only = state.ai_override is not None
    return {"presets": PRESETS,
            "config": {"preset": preset, "base_url": base_url, "model": model,
                       "has_key": bool(config.api_key), "key_env": PRESETS[preset]["key_env"],
                       "custom_base_url": bool(config.base_url)
                       and config.base_url != PRESETS[preset]["base_url"],
                       "session_only": session_only},
            "status": status, "local": bool(client.is_local),
            "host": urlparse(base_url).hostname or base_url, "label": client.label,
            "env_file": str(env_file())}


def _status(state, preset: str, base_url: str, api_key: str, model: str, *,
            cached: bool = True) -> Dict[str, Any]:
    from ..ai.providers import LLMConfig, make_client

    def compute() -> Dict[str, Any]:
        try:
            ok, message = make_client(LLMConfig(preset=preset, base_url=base_url,
                                                api_key=api_key, model=model,
                                                timeout=CHECK_TIMEOUT)).check()
        except Exception as exc:        # noqa: BLE001 - reported as "not ready"
            ok, message = False, str(exc)
        return {"ok": bool(ok), "message": str(message)}
    if not cached:
        return compute()
    key = "ai-status:" + hashlib.sha256("\0".join((preset, base_url, api_key, model))
                                        .encode("utf-8")).hexdigest()
    return state.cached(key, 30, compute)


def _requested(state, data: Dict[str, Any]):
    """An LLMConfig from a request body, falling back on the settings in use."""
    from ..ai.providers import PRESETS, LLMConfig
    current = state.ai_config()
    preset = need(data, "preset", str, default=current.preset)
    if preset not in PRESETS:
        raise bad_request("preset: one of %s" % ", ".join(PRESETS))
    base_url = need(data, "base_url", str, default=None)
    if base_url is None:
        base_url = current.base_url if preset == current.preset else ""
    base_url = base_url.strip()
    if base_url and urlparse(base_url).scheme not in ("http", "https"):
        raise bad_request("base_url must be an http:// or https:// address")
    if base_url == PRESETS[preset]["base_url"]:
        base_url = ""
    model = need(data, "model", str, default=None)
    if model is None:
        model = current.model if preset == current.preset else ""
    api_key = need(data, "api_key", str, default=None)
    if api_key is None:
        api_key = current.api_key if preset == current.preset else \
            os.environ.get(PRESETS[preset]["key_env"] or "-", "")
    return LLMConfig(preset=preset, base_url=base_url, api_key=api_key.strip(),
                     model=model.strip())


@route("GET", "/api/ai/config", local=True)
def ai_config(request: Request) -> Dict[str, Any]:
    return _config_view(request.state, request.state.ai_config(),
                        check=request.q("check", "1") != "0")


@route("PUT", "/api/ai/config", local=True)
def ai_config_set(request: Request) -> Dict[str, Any]:
    from ..ai.providers import save_config
    state = request.state
    data = request.json()
    config = _requested(state, data)
    save = data.get("save", True)
    if not isinstance(save, bool):
        raise bad_request("save must be true or false")
    saved_to = None
    if save:
        saved_to = str(save_config(config))
    with state.ai_lock:
        state.ai_override = None if save and _same(config) else config
    view = _config_view(state, config, check=False)
    view["saved_to"] = saved_to
    return view


def _same(config) -> bool:
    """True when the saved settings, read back, are the ones just saved (no environment
    variable overrides them), so the server can follow the saved file."""
    from ..ai.providers import load_config
    loaded = load_config()
    return (loaded.preset, loaded.base_url, loaded.api_key, loaded.model) == (
        config.preset, config.base_url, config.api_key, config.model)


@route("GET", "/api/ai/models", local=True)
def ai_models(request: Request) -> Dict[str, Any]:
    from ..ai.providers import LLMConfig, make_client
    state = request.state
    data = {k: v for k, v in request.query.items() if k in ("preset", "base_url") and v}
    config = _requested(state, data)

    def compute():
        client = make_client(LLMConfig(preset=config.preset, base_url=config.base_url,
                                       api_key=config.api_key, model="-",
                                       timeout=CHECK_TIMEOUT))
        try:
            return {"models": client.models(), "local": bool(client.is_local)}
        except Exception:               # noqa: BLE001 - no list, the user types a name
            return {"models": [], "local": bool(client.is_local)}
    key = "ai-models:" + hashlib.sha256("\0".join((config.preset, config.base_url,
                                                   config.api_key)).encode()).hexdigest()
    return state.cached(key, 30, compute)


@route("POST", "/api/ai/check", local=True)
def ai_check(request: Request) -> Dict[str, Any]:
    from ..ai.llm import DEFAULT_MODEL
    from ..ai.providers import PRESETS
    state = request.state
    config = _requested(state, request.json())
    model = config.model or (DEFAULT_MODEL if config.preset == "ollama" else "")
    status = _status(state, config.preset, config.base_url or PRESETS[config.preset]["base_url"],
                     config.api_key, model, cached=False)
    return status


# ------------------------------------------------------------------ the AI auditor
def _agent():
    try:
        from ..ai import agent
    except ImportError as exc:
        raise ApiError(501, "unavailable", "The AI auditor is not installed (sca/ai/agent.py): "
                                           "%s" % exc)
    if not hasattr(agent, "AuditSession"):
        raise ApiError(501, "unavailable", "The AI auditor is not available.")
    return agent


def _short(value: Any, limit: int = 4000) -> Any:
    """A bounded copy of an event's data for the job log."""
    import json
    value = json_safe(value)
    text = json.dumps(value, ensure_ascii=False)
    if len(text) <= limit:
        return value
    if isinstance(value, dict):
        return {k: (_short(v, limit // max(1, len(value))) if not isinstance(v, (bool, int, float))
                    else v) for k, v in value.items()}
    if isinstance(value, list):
        return [_short(v, limit // 4) for v in value[:4]] + ["..."]
    return str(value)[:limit] + "…"


@route("POST", "/api/ai/audit", local=True)
def audit(request: Request) -> Dict[str, Any]:
    from ..ai.providers import make_client
    from ..learn import loop
    agent = _agent()
    state = request.state
    data = request.json()
    message = need(data, "message", str, required=True).strip()
    if not message:
        raise bad_request("message is required")
    lang = data.get("lang") or "en"
    if lang not in LANGS:
        raise bad_request("lang must be en or ar")
    max_steps = need(data, "max_steps", int, default=12)
    if not 1 <= max_steps <= getattr(agent, "MAX_STEPS", 40):
        raise bad_request("max_steps must be from 1 to %d" % getattr(agent, "MAX_STEPS", 40))
    permissions = data.get("permissions") or {}
    if not isinstance(permissions, dict) or not all(isinstance(v, bool)
                                                    for v in permissions.values()):
        raise bad_request("permissions must map names to true or false")
    session_id: Optional[str] = data.get("session")
    if session_id is not None:
        record = state.audits.get(session_id) if isinstance(session_id, str) else None
        if record is None:
            raise not_found("No audit session %s" % session_id)
        sid = record["sid"]
    else:
        sid = need(data, "sid", str, required=True)
        state.results.get(sid)                      # 404 for an unknown scan
        record = None
    entry = state.results.get(sid)
    if record is None:
        session_id = state.audits.add(sid, None)
        record = state.audits.get(session_id)
    if not record["lock"].acquire(blocking=False):
        raise conflict("This audit session is still answering. Wait or cancel it.")

    def work(job: Job) -> Dict[str, Any]:
        try:
            session = record["session"]
            if session is None:
                job.event("step", "Reading the scanned files")
                try:
                    files = state.results.files(entry, lambda: loop.load_files(
                        entry.result.target, bool(entry.options.get("apk_tools"))))
                except Exception:           # noqa: BLE001 - the auditor works without them
                    files = None
                job.check()
                session = agent.AuditSession(make_client(state.ai_config()), entry.result,
                                             files, state.storage(), permissions=permissions,
                                             lang=lang)
                record["session"] = session
            else:
                if permissions and hasattr(session, "permissions"):
                    session.permissions = dict(permissions)
                if hasattr(session, "lang"):
                    session.lang = lang

            def on_event(kind: str, payload: Any) -> None:
                payload = payload if isinstance(payload, dict) else {"value": payload}
                if kind == "say":
                    text = str(payload.get("text", ""))
                elif kind == "tool":
                    text = str(payload.get("tool", "tool"))
                else:
                    text = str(payload.get("text", kind))
                job.event(kind if kind in ("tool", "say") else "step", text[:2000],
                          data=_short(payload))

            out = session.run(message, on_event=on_event, max_steps=max_steps,
                              cancelled=lambda: job.cancelled)
            out = out if isinstance(out, dict) else {"answer": str(out)}
            return {"session": session_id, "sid": sid, "answer": out.get("answer", ""),
                    "changes": out.get("changes") or {}}
        finally:
            record["lock"].release()

    try:
        job = start_job(request, "audit", work)
    except BaseException:
        record["lock"].release()
        raise
    return {"job": job.id, "session": session_id}


@route("GET", "/api/ai/audit/<session>", local=True)
def audit_session(request: Request) -> Dict[str, Any]:
    record = request.state.audits.get(request.params["session"])
    if record is None:
        raise not_found("No audit session %s" % request.params["session"])
    session = record["session"]
    transcript = list(getattr(session, "transcript", []) or []) if session is not None else []
    return {"session": request.params["session"], "sid": record["sid"],
            "busy": record["lock"].locked(), "transcript": json_safe(transcript)}
