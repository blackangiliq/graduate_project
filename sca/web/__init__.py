"""The web interface: a standard-library HTTP server for the React front-end (web/, built
into sca/web/static) and the JSON API described in docs/WEB_API.md.

    python -m sca ui                  start it (http://127.0.0.1:8765)
    from sca.web import serve, make_server
"""
from .server import make_server, serve

__all__ = ["make_server", "serve"]
