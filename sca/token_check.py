"""Opt-in identity probes against fixed official SaaS endpoints."""
import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, build_opener
from .google_key_check import NoRedirect

PROVIDERS = {
    "github": ("GitHub", "https://api.github.com/user", "GET", "login", "https://docs.github.com/en/rest/users/users#get-the-authenticated-user"),
    "gitlab": ("GitLab.com", "https://gitlab.com/api/v4/personal_access_tokens/self", "GET", "active", "https://docs.gitlab.com/api/personal_access_tokens/"),
    "slack": ("Slack", "https://slack.com/api/auth.test", "POST", "ok", "https://docs.slack.dev/reference/methods/auth.test/"),
}

def detect_provider(value):
    if re.fullmatch(r"(?:gh[pousr]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+)", value):
        return "github"
    if re.fullmatch(r"glpat-[A-Za-z0-9_-]+", value):
        return "gitlab"
    if re.fullmatch(r"xox[bpa]-[A-Za-z0-9-]+", value):
        return "slack"
    return None

def check_token(value, provider):
    if provider not in PROVIDERS or detect_provider(value) != provider:
        raise ValueError("Unsupported token or provider mismatch; no request sent")
    name, endpoint, method, success_field, documentation = PROVIDERS[provider]
    evidence = {"checked_at": datetime.now(timezone.utc).isoformat(),
                "key_sha256": hashlib.sha256(value.encode()).hexdigest(),
                "service": name, "endpoint": endpoint, "method": method,
                "documentation": documentation, "outcome": "inconclusive",
                "interpretation": "Identity operation only. Failure never establishes safety; success does not establish all permissions or exploitability."}
    request = Request(endpoint, data=b"" if method == "POST" else None, method=method,
                      headers={"Authorization": "Bearer " + value,
                               "User-Agent": "AndroidSecurityScanner/1.0",
                               "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"})
    try:
        try:
            response = build_opener(NoRedirect).open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            evidence["http_status"] = response.code
            raw = response.read(65537)
            evidence["request_id"] = response.headers.get("X-GitHub-Request-Id") or response.headers.get("X-Request-Id") or response.headers.get("X-Slack-Req-Id")
            evidence["reported_scopes"] = response.headers.get("X-OAuth-Scopes")
            evidence["retry_after"] = response.headers.get("Retry-After")
        evidence["response_truncated"] = len(raw) > 65536
        body = raw[:65536].decode("utf-8", "replace").replace(value, "[credential]")
        evidence["response_body"] = body
        payload = json.loads(body)
        if not isinstance(payload, dict):
            return evidence
        evidence["reason"] = payload.get("error") or payload.get("message") or ""
        accepted = (evidence["http_status"] == 200 and not evidence["response_truncated"]
                    and success_field in payload and not payload.get("error")
                    and (payload[success_field] is True if provider in ("slack", "gitlab") else isinstance(payload[success_field], str) and bool(payload[success_field])))
        if accepted:
            evidence["outcome"] = "authentication_accepted"
        elif evidence["http_status"] == 401 or (provider == "slack" and payload.get("error") in ("invalid_auth", "token_revoked", "token_expired")):
            evidence["outcome"] = "authentication_rejected"
        elif evidence["http_status"] == 403 or (provider == "slack" and payload.get("ok") is False):
            evidence["outcome"] = "operation_denied"
    except (OSError, ValueError):
        evidence["reason"] = "Network/TLS failure or unreadable response; no safety conclusion."
    return evidence
