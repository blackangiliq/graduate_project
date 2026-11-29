"""Explicit, bounded Google Geocoding probe; never claims global restrictions."""
import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

SERVICES = {
    "geocoding": ("Google Geocoding API", "https://maps.googleapis.com/maps/api/geocode/json", {"address": "Baghdad, Iraq"}, "results"),
    "timezone": ("Google Time Zone API", "https://maps.googleapis.com/maps/api/timezone/json", {"location": "33.3152,44.3661", "timestamp": "1700000000"}, "timeZoneId"),
    "youtube": ("YouTube public categories", "https://www.googleapis.com/youtube/v3/videoCategories", {"part": "snippet", "regionCode": "IQ"}, "items"),
    "gemini_models": ("Gemini model catalog", "https://generativelanguage.googleapis.com/v1beta/models", {"pageSize": "1"}, "models"),
    "firebase_config": ("Firebase public configuration", "https://identitytoolkit.googleapis.com/v1/projects", {}, "projectId"),
}

def check_google_key(key, service="geocoding"):
    if not re.fullmatch(r"AIza[0-9A-Za-z_-]{35}", key):
        raise ValueError("Expected a complete Google API key")
    name, endpoint, params, success_field = SERVICES[service]
    result = {"checked_at": datetime.now(timezone.utc).isoformat(),
              "key_sha256": hashlib.sha256(key.encode()).hexdigest(),
              "service": name, "service_id": service, "endpoint": endpoint,
              "request": {"parameters": params, "app_identity_headers": False},
              "scope": "One request from this scanner network. Other APIs and IP restrictions remain unknown."}
    request = Request(endpoint + "?" + urlencode(dict(params, key=key)),
                      headers={"User-Agent": "AndroidSecurityScanner/1.0"})
    try:
        try:
            response = build_opener(NoRedirect).open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            result["http_status"] = response.code
            raw = response.read(65537)
        result["response_truncated"] = len(raw) > 65536
        body = raw[:65536].decode("utf-8", "replace").replace(key, "[key]")
        result["response_body"] = body
        payload = json.loads(body)
        status = payload.get("status")
        result["provider_status"] = status
        error = payload.get("error", {})
        if not isinstance(error, dict):
            error = {}
        result["reason"] = payload.get("error_message") or payload.get("errorMessage") or error.get("message") or ""
        result["provider_error_status"] = error.get("status")
        result["error_details"] = error.get("details", [])
        accepted = (result["http_status"] == 200 and not result["response_truncated"]
                    and not error and success_field in payload
                    and (status == "OK" if service in ("geocoding", "timezone") else True))
        result["outcome"] = ("accepted_from_scanner" if accepted else
                             "request_denied" if status == "REQUEST_DENIED" or result["http_status"] in (401, 403)
                             else "inconclusive")
        result["interpretation"] = (
            "This operation succeeded from this network; global restrictions and exploitability are unknown."
            if accepted else "This operation did not succeed. This does not establish that the key is safe or restricted across other APIs.")
        if service == "firebase_config" and accepted:
            result["interpretation"] = "Public Firebase configuration read succeeded; expected client behavior, not proof of data access or a vulnerability."
        if service == "gemini_models" and accepted:
            result["interpretation"] = "Model catalog read succeeded; model generation, billing and private data access were not tested."

    except (OSError, URLError, ValueError):
        result["outcome"] = "inconclusive"
        result["transport_error"] = "Network/TLS failure or unreadable provider response; no conclusion."
    return result


def check_google_services(key, services):
    selected = list(dict.fromkeys(services))
    if not selected or any(service not in SERVICES for service in selected):
        raise ValueError("Select known services")
    return {"key_sha256": hashlib.sha256(key.encode()).hexdigest(),
            "overall": "No global safety verdict. Review each operation and Cloud key restrictions.",
            "not_tested": [service for service in SERVICES if service not in selected],
            "coverage": "Selected operations only; not all Google services. No private user data or generated model content requested.",
            "results": [check_google_key(key, service) for service in selected]}
