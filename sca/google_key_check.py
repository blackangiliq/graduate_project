"""Explicit, bounded Google service probes; never claim global restrictions."""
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
    "elevation": ("Google Elevation API", "https://maps.googleapis.com/maps/api/elevation/json", {"locations": "33.3152,44.3661"}, "results"),
    "youtube": ("YouTube public categories", "https://www.googleapis.com/youtube/v3/videoCategories", {"part": "snippet", "regionCode": "IQ"}, "items"),
    "gemini_models": ("Gemini model catalog", "https://generativelanguage.googleapis.com/v1beta/models", {"pageSize": "1"}, "models"),
    "firebase_config": ("Firebase public configuration", "https://identitytoolkit.googleapis.com/v1/projects", {}, "projectId"),
    "translation_languages": ("Cloud Translation language catalog", "https://translation.googleapis.com/language/translate/v2/languages", {"target": "en"}, "data"),
}

DOCS = {
    "geocoding": "https://developers.google.com/maps/documentation/geocoding/requests-geocoding",
    "timezone": "https://developers.google.com/maps/documentation/timezone/requests-timezone",
    "elevation": "https://developers.google.com/maps/documentation/elevation/requests-elevation",
    "youtube": "https://developers.google.com/youtube/v3/docs/videoCategories/list",
    "gemini_models": "https://ai.google.dev/api/models#method:-models.list",
    "firebase_config": "https://firebase.google.com/docs/projects/api-keys",
    "translation_languages": "https://docs.cloud.google.com/translate/docs/reference/rest/v2/languages",
}


def denial_reason(evidence):
    """Describe the provider's reason, without interpreting every 403 as a valid key."""
    words = " ".join(str(evidence.get(k) or "") for k in
                     ("reason", "provider_error_status", "error_details")).lower()
    if any(word in words for word in ("api_key_invalid", "api key not valid", "api key is invalid",
                                      "invalid api key", "key has been expired")):
        return "invalid_key"
    if any(word in words for word in ("api_key_android_app_blocked", "api_key_ios_app_blocked",
                                      "api_key_http_referrer_blocked", "api_key_ip_address_blocked",
                                      "referer restrictions", "referrer restrictions")):
        return "application_restriction"
    if any(word in words for word in ("service_disabled", "api_key_service_blocked",
                                      "api has not been used", "not enabled", "api is not activated")):
        return "service_disabled_or_blocked"
    if "billing" in words:
        return "billing_required"
    if "quota" in words or evidence.get("http_status") == 429:
        return "quota_or_rate_limit"
    return "request_denied" if evidence.get("http_status") in (401, 403) or \
        evidence.get("provider_status") == "REQUEST_DENIED" else "unknown"

def check_google_key(key, service="geocoding"):
    if not re.fullmatch(r"AIza[0-9A-Za-z_-]{35}", key):
        raise ValueError("Expected a complete Google API key")
    name, endpoint, params, success_field = SERVICES[service]
    result = {"checked_at": datetime.now(timezone.utc).isoformat(),
              "key_sha256": hashlib.sha256(key.encode()).hexdigest(),
              "service": name, "service_id": service, "endpoint": endpoint,
              "method": "GET", "attempted": False, "documentation": DOCS[service],
              "request": {"parameters": params, "app_identity_headers": False},
              "scope": "One request from this scanner network. Other APIs and IP restrictions remain unknown."}
    request = Request(endpoint + "?" + urlencode(dict(params, key=key)),
                      headers={"User-Agent": "AndroidSecurityScanner/1.0"})
    try:
        try:
            result["attempted"] = True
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
        if not isinstance(payload, dict):
            raise ValueError("Expected a JSON object")
        status = payload.get("status")
        result["provider_status"] = status
        error = payload.get("error", {})
        if not isinstance(error, dict):
            error = {}
        result["reason"] = payload.get("error_message") or payload.get("errorMessage") or error.get("message") or ""
        result["provider_error_status"] = error.get("status")
        result["error_details"] = error.get("details", [])
        expected = success_field in payload
        if service == "translation_languages":
            expected = isinstance(payload.get("data"), dict) and isinstance(payload["data"].get("languages"), list)
        accepted = (result["http_status"] == 200 and not result["response_truncated"]
                    and not error and expected
                    and (status == "OK" if service in ("geocoding", "timezone", "elevation") else True))
        result["denial_reason"] = denial_reason(result) if not accepted else ""
        result["outcome"] = ("accepted_from_scanner" if accepted else
                             "authentication_rejected" if result["denial_reason"] == "invalid_key" else
                             "request_denied" if status == "REQUEST_DENIED" or result["http_status"] in (401, 403)
                             else "inconclusive")
        result["interpretation"] = (
            "This operation succeeded from this network; global restrictions and exploitability are unknown."
            if accepted else "This operation did not succeed. This does not establish that the key is safe or restricted across other APIs.")
        if service == "firebase_config" and accepted:
            result["evidence_scope"] = "public_configuration"
            result["interpretation"] = "Public Firebase configuration read succeeded; expected client behavior, not proof of data access or a vulnerability."
        if service == "gemini_models" and accepted:
            result["interpretation"] = "Model catalog read succeeded; model generation, billing and private data access were not tested."
        if service == "translation_languages" and accepted:
            result["interpretation"] = "Language catalog read succeeded; text translation, private data and billing were not tested."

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
