"""The routing table of the JSON API and the small request/response types its handlers
use. The handlers live in the api_*.py modules and register themselves with @route."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Pattern
from urllib.parse import parse_qs

JSON_LIMIT = 4 << 20
LANGS = ("en", "ar")


class ApiError(Exception):
    """An error the client sees as {"error": {"code": ..., "message": ...}}."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def bad_request(message: str) -> ApiError:
    return ApiError(400, "bad_request", message)


def not_found(message: str = "Not found.") -> ApiError:
    return ApiError(404, "not_found", message)


def forbidden(message: str = "Not available on the hosted service.") -> ApiError:
    return ApiError(403, "forbidden", message)


def conflict(message: str) -> ApiError:
    return ApiError(409, "conflict", message)


def failed(message: str, status: int = 500) -> ApiError:
    return ApiError(status, "failed", message)


@dataclass
class Reply:
    """A response that is not a JSON object (a file, a YAML text, a report)."""
    body: bytes
    content_type: str = "application/octet-stream"
    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def attachment(cls, body: Any, filename: str, content_type: str) -> "Reply":
        data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", filename) or "download"
        return cls(data, content_type, headers={
            "Content-Disposition": 'attachment; filename="%s"' % safe})


@dataclass
class Request:
    state: Any
    method: str
    path: str
    params: Dict[str, str]
    query_string: str
    headers: Any
    raw: Optional[bytes] = None
    _json: Any = None

    @property
    def query(self) -> Dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.query_string, keep_blank_values=True).items()}

    def q(self, name: str, default: str = "") -> str:
        return self.query.get(name, default)

    def int_q(self, name: str, default: int, low: int, high: int) -> int:
        text = self.query.get(name, "")
        if text == "":
            return default
        try:
            return max(low, min(high, int(text)))
        except ValueError:
            raise bad_request("%s must be a number" % name)

    def lang(self) -> str:
        lang = self.query.get("lang", "en")
        return lang if lang in LANGS else "en"

    def json(self) -> Dict[str, Any]:
        if self._json is None:
            if not self.raw:
                self._json = {}
            else:
                try:
                    self._json = json.loads(self.raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    raise bad_request("The request body is not valid JSON.")
            if not isinstance(self._json, dict):
                raise bad_request("The request body must be a JSON object.")
        return self._json


@dataclass
class Route:
    method: str
    pattern: Pattern[str]
    handler: Callable[[Request], Any]
    body: str = "json"               # "json", "raw" or "none"
    limit: Optional[Callable[[Any], int]] = None    # bytes allowed for a raw body
    local: bool = False              # not available in hosted mode
    public: bool = False             # no token needed (documentation images)


ROUTES: List[Route] = []


def route(method: str, path: str, *, body: str = "json", limit=None, local: bool = False,
          public: bool = False):
    """Register a handler. <name> in the path matches one segment, <name:rest> the rest."""
    def compile_path(text: str) -> Pattern[str]:
        out = ""
        for part in re.split(r"(<[a-z_]+(?::rest)?>)", text):
            match = re.fullmatch(r"<([a-z_]+)(:rest)?>", part)
            if match:
                out += "(?P<%s>%s)" % (match.group(1), ".+" if match.group(2) else "[^/]+")
            else:
                out += re.escape(part)
        return re.compile("^" + out + "$")

    def register(handler):
        ROUTES.append(Route(method, compile_path(path), handler, body, limit, local, public))
        return handler
    return register


def find(method: str, path: str):
    """(route, params) for the request, (None, allowed methods) when only the method does
    not match, (None, None) when nothing matches."""
    methods = []
    for entry in ROUTES:
        match = entry.pattern.match(path)
        if match:
            if entry.method == method:
                return entry, match.groupdict()
            methods.append(entry.method)
    return None, (methods or None)


def need(data: Dict[str, Any], name: str, kind: type, *, default: Any = None,
         required: bool = False) -> Any:
    """A field of a JSON body, of the given type (bool is not accepted as int)."""
    if name not in data or data[name] is None:
        if required:
            raise bad_request("%s is required" % name)
        return default
    value = data[name]
    if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
        raise bad_request("%s must be a whole number" % name)
    if kind is float and (isinstance(value, bool) or not isinstance(value, (int, float))):
        raise bad_request("%s must be a number" % name)
    if kind not in (int, float) and not isinstance(value, kind):
        raise bad_request("%s has the wrong type" % name)
    return value


def authorized(data: Dict[str, Any]) -> None:
    if data.get("authorized") is not True:
        raise bad_request("Confirm that you own these keys or resources, or are authorized to "
                          "test them (authorized: true).")
