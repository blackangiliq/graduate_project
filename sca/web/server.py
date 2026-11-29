"""The web server of the new interface: the built React front-end and the JSON API
(docs/WEB_API.md), with the standard library only.

    python -m sca ui                  http://127.0.0.1:8765, opens the browser
    python -m sca ui --port 9000 --no-browser
    SCA_HOSTED=1 python -m sca ui --host 0.0.0.0 --port 8501 --no-browser    (Docker)

Security of every request:
  * Host must name this server (127.0.0.1:<port>, localhost:<port>, [::1]:<port>, or a
    name listed in SCA_PUBLIC_HOST), which defeats DNS rebinding; an Origin header, when
    sent, must name it too.
  * /api/ needs the X-SCA-Token header: a random token made at start and written into the
    served index.html. Only GET /api/images/<name> (documentation images, for <img>) is
    exempt; it still passes the Host check.
  * Bodies are bounded (JSON 4 MiB; uploads as the dashboard; chunked bodies refused).
  * Every response has a strict Content-Security-Policy, nosniff and no-referrer;
    /api/ responses are not cached.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlsplit

from .jobs import json_safe
from .routes import JSON_LIMIT, ApiError, Reply, Request, find
from .state import AppState, NotFound

STATIC = Path(__file__).resolve().parent / "static"
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
TOKEN_META = re.compile(r'<meta\s+name="sca-token"\s+content="[^"]*"\s*/?>', re.IGNORECASE)
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".json": "application/json", ".map": "application/json", ".svg": "image/svg+xml",
        ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
        ".webp": "image/webp", ".ico": "image/x-icon", ".woff": "font/woff",
        ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
        ".txt": "text/plain; charset=utf-8", ".wasm": "application/wasm",
        ".webmanifest": "application/manifest+json"}
LOOPBACK = ("127.0.0.1", "localhost", "::1")
# shown when the front-end has not been built (no index.html in the static folder)
NOT_BUILT = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Secure Code Analyzer</title></head>
<body><h1>Secure Code Analyzer</h1>
<p>The web interface has not been built yet. Build it with
<code>cd web &amp;&amp; npm install &amp;&amp; npm run build</code> (it is written into
<code>sca/web/static</code>), or start the previous dashboard with
<code>python -m sca ui --classic</code>.</p>
<p>The JSON API is running; see <code>docs/WEB_API.md</code>.</p></body></html>
"""


def _host_name(value: str) -> str:
    """The name part of a Host value: "[::1]:80" -> "[::1]", "example.org:80" -> "example.org"."""
    if value.startswith("["):
        return value.split("]", 1)[0] + "]"
    return value.split(":", 1)[0]


def _load_api() -> None:
    """Import the handler modules once, so that their routes are registered."""
    from . import api_core, api_keys, api_learning, api_rules, api_runtime, api_scans  # noqa: F401
    from . import api_ai, api_endpoints  # noqa: F401


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, state: Optional[AppState] = None,
                 static: Optional[Path] = None) -> None:
        host = address[0]
        self.static_dir = Path(static or os.environ.get("SCA_WEB_STATIC") or STATIC).resolve()
        if ":" in host:
            import socket
            self.address_family = socket.AF_INET6
        self.state = state or AppState(local_view=host in LOOPBACK)
        super().__init__(address, Handler)
        self.allowed_hosts, self.public_names = self._allowed_hosts(host)
        _load_api()

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def _allowed_hosts(self, host: str):
        """(exact host:port values, names allowed on any port). SCA_PUBLIC_HOST is a comma
        list of "name:port" or "name" entries (a name alone allows any port)."""
        port = self.port
        exact = {"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port}
        if host not in LOOPBACK and host not in ("0.0.0.0", "::", ""):
            exact.add(("[%s]:%d" if ":" in host else "%s:%d") % (host, port))
        names = set()
        for item in os.environ.get("SCA_PUBLIC_HOST", "").split(","):
            item = item.strip().lower()
            if not item:
                continue
            if _host_name(item) == item:
                names.add(item)
            else:
                exact.add(item)
        return {name.lower() for name in exact}, names

    def host_allowed(self, value: Optional[str]) -> bool:
        if not value:
            return False
        value = value.strip().lower()
        return value in self.allowed_hosts or _host_name(value) in self.public_names

    def url(self) -> str:
        host = self.server_address[0]
        shown = "127.0.0.1" if host in ("0.0.0.0", "", "localhost") else (
            "[::1]" if host in ("::", "::1") else host)
        return "http://%s:%d/" % (shown, self.port)


class Handler(BaseHTTPRequestHandler):
    server: WebServer
    protocol_version = "HTTP/1.1"
    server_version = "SecureCodeAnalyzer"
    sys_version = ""
    timeout = 600

    def log_message(self, format: str, *args: Any) -> None:     # noqa: A002
        if os.environ.get("SCA_WEB_LOG") == "1":
            sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    # ------------------------------------------------------------------ verbs
    def do_GET(self) -> None:
        self._handle("GET")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    # ------------------------------------------------------------------ dispatch
    def _handle(self, method: str) -> None:
        state = self.server.state
        self._body_read = False
        try:
            parts = urlsplit(self.path)
            path = unquote(parts.path)
            if not self.server.host_allowed(self.headers.get("Host")):
                self.close_connection = True
                raise ApiError(403, "forbidden", "Unknown Host header.")
            origin = self.headers.get("Origin")
            if origin is not None and not self._origin_allowed(origin):
                self.close_connection = True
                raise ApiError(403, "forbidden", "Cross-origin requests are not allowed.")
            if path == "/api" or path.startswith("/api/"):
                self._api(method, path, parts.query)
            elif method in ("GET", "HEAD"):
                self._static(path, head=method == "HEAD")
            else:
                self.close_connection = True
                raise ApiError(405, "bad_request", "Method not allowed.")
        except ApiError as exc:
            self._discard_body()
            self._error(exc.status, exc.code, exc.message)
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as exc:            # noqa: BLE001
            if os.environ.get("SCA_WEB_LOG") == "1":
                traceback.print_exc()
            message = "The request failed." if state.hosted else "The request failed: %s" % exc
            try:
                self._error(500, "failed", message)
            except OSError:
                self.close_connection = True

    def _origin_allowed(self, origin: str) -> bool:
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return False
        return self.server.host_allowed(parts.netloc)

    def _api(self, method: str, path: str, query: str) -> None:
        state = self.server.state
        entry, params = find("GET" if method == "HEAD" else method, path)
        if entry is None or not entry.public:
            token = self.headers.get("X-SCA-Token") or ""
            if not hmac.compare_digest(token.encode("utf-8", "replace"),
                                       state.token.encode("utf-8")):
                self.close_connection = True
                raise ApiError(403, "forbidden", "Missing or wrong X-SCA-Token header.")
        if entry is None:
            self.close_connection = True
            if params:
                raise ApiError(405, "bad_request", "Method not allowed.")
            raise ApiError(404, "not_found", "No such API endpoint.")
        if entry.local and state.hosted:
            self.close_connection = True
            raise ApiError(403, "forbidden", "Not available on the hosted service.")
        raw = self._body(entry)
        request = Request(state, method, path, params, query, self.headers, raw)
        try:
            result = entry.handler(request)
        except NotFound as exc:
            raise ApiError(404, "not_found", str(exc))
        if isinstance(result, Reply):
            self._send(result.status, result.body, result.content_type, result.headers,
                       api=True, head=method == "HEAD")
        else:
            body = json.dumps(json_safe(result), ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8", api=True,
                       head=method == "HEAD")

    def _discard_body(self, most: int = 1 << 16) -> None:
        """Read a small body the request was refused with. A socket closed with unread data
        is reset on Windows, and the client then loses the error response."""
        if self._body_read:
            return
        self._body_read = True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return
        if 0 < length <= most:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _body(self, entry) -> Optional[bytes]:
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise ApiError(411, "bad_request", "Send the body with a Content-Length.")
        length_text = self.headers.get("Content-Length")
        if length_text is None:
            return None
        try:
            length = int(length_text)
        except ValueError:
            self.close_connection = True
            raise ApiError(400, "bad_request", "Invalid Content-Length.")
        if length < 0:
            self.close_connection = True
            raise ApiError(400, "bad_request", "Invalid Content-Length.")
        if entry.body == "none" and length == 0:
            return None
        limit = entry.limit(self.server.state) if entry.limit else JSON_LIMIT
        if length > limit:
            self.close_connection = True
            raise ApiError(413, "bad_request", "The request body is too large (at most %d MiB)."
                           % max(1, limit >> 20))
        data = bytearray()
        self._body_read = True
        while len(data) < length:
            chunk = self.rfile.read(min(1 << 20, length - len(data)))
            if not chunk:
                self.close_connection = True
                raise ApiError(400, "bad_request", "The request body ended early.")
            data += chunk
        return bytes(data)

    # ------------------------------------------------------------------ static files
    def _static(self, path: str, head: bool = False) -> None:
        file = self._static_file(path)
        if file is None and not (self.server.static_dir / "index.html").is_file() \
                and "." not in path.rsplit("/", 1)[-1]:
            self._send(200, NOT_BUILT.encode("utf-8"), MIME[".html"], head=head,
                       headers={"Cache-Control": "no-store"})
            return
        if file is None:
            raise ApiError(404, "not_found", "Not found.")
        if file.name == "index.html" and file.parent == self.server.static_dir:
            self._send(200, self._index(file), MIME[".html"], head=head,
                       headers={"Cache-Control": "no-store"})
            return
        cache = ("public, max-age=31536000, immutable" if "assets" in file.parts
                 else "no-cache")
        self._send(200, file.read_bytes(), MIME.get(file.suffix.lower(),
                                                    "application/octet-stream"),
                   headers={"Cache-Control": cache}, head=head)

    def _static_file(self, path: str) -> Optional[Path]:
        root = self.server.static_dir
        segments = [s for s in path.split("/") if s]
        if any(s in (".", "..") or "\\" in s or ":" in s or "\0" in s for s in segments):
            return None
        candidates = [segments] if segments else []
        if "assets" in segments:             # a deep link loads ./assets/... relative to it
            last = len(segments) - 1 - segments[::-1].index("assets")
            candidates.append(segments[last:])
        for parts in candidates:
            target = root.joinpath(*parts)
            try:
                resolved = target.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if resolved.is_file() and (resolved == root or root in resolved.parents) \
                    and not resolved.name.startswith("."):
                return resolved
        if segments and "." in segments[-1]:
            return None                       # a missing asset, not a page of the app
        index = root / "index.html"
        return index if index.is_file() else None

    def _index(self, file: Path) -> bytes:
        html = file.read_text(encoding="utf-8")
        meta = '<meta name="sca-token" content="%s" />' % self.server.state.token
        if TOKEN_META.search(html):
            html = TOKEN_META.sub(lambda _: meta, html, count=1)
        elif re.search(r"<head[^>]*>", html, re.IGNORECASE):
            html = re.sub(r"(<head[^>]*>)", lambda m: m.group(1) + "\n    " + meta, html,
                          count=1, flags=re.IGNORECASE)
        else:
            html = meta + html
        return html.encode("utf-8")

    # ------------------------------------------------------------------ responses
    def _error(self, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}},
                          ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", api=True)

    def _send(self, status: int, body: bytes, content_type: str, headers=None, *,
              api: bool = False, head: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        extra = dict(headers or {})
        if api and "Cache-Control" not in extra:
            extra["Cache-Control"] = "no-store"
        for key, value in extra.items():
            self.send_header(key, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not head:
            self.wfile.write(body)


def make_server(host: str = "127.0.0.1", port: int = 8765,
                state: Optional[AppState] = None, static: Optional[Path] = None) -> WebServer:
    return WebServer((host, port), state, static)


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> int:
    """Start the server and block until Ctrl+C."""
    try:
        server = make_server(host, port)
    except OSError as exc:
        print("The web interface cannot listen on %s:%d: %s" % (host, port, exc))
        return 1
    url = server.url()
    mode = " (hosted mode)" if server.state.hosted else ""
    print("Secure Code Analyzer web interface%s at %s  (press Ctrl+C to stop)" % (mode, url))
    if not (server.static_dir / "index.html").is_file():
        print("Note: the front-end is not built (%s is missing). Build it with: cd web && "
              "npm install && npm run build" % (server.static_dir / "index.html"))
    if host not in LOOPBACK and not server.state.hosted:
        print("Warning: listening on %s, not only on this computer. Anyone who can reach this "
              "address can load the page, which holds the access token." % host)
    if open_browser:
        threading.Timer(0.3, _open, [url]).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _open(url: str) -> None:
    import webbrowser
    try:
        webbrowser.open(url)
    except Exception:            # noqa: BLE001 - no browser is not an error
        pass


def routes_summary() -> Iterable[str]:
    _load_api()
    from .routes import ROUTES
    return ["%s %s" % (r.method, r.pattern.pattern) for r in ROUTES]
