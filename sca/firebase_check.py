"""Explicit anonymous Firebase path probes. No credentials, writes or enumeration."""
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, quote, urlencode
from urllib.request import Request, build_opener
from urllib.error import HTTPError
from .google_key_check import NoRedirect

def target_url(kind, target, path=""):
    if kind == "rtdb":
        u = urlsplit(target)
        if (u.scheme != "https" or u.username or u.password or u.port or u.query or u.fragment
            or not re.fullmatch(r"[a-z0-9-]+(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)", u.hostname or "")):
            raise ValueError("Provide an exact HTTPS Firebase database URL without credentials/query")
        base = u.path.rstrip("/")
        if base.endswith(".json"):
            base = base[:-5]
        location = base + "/" + path.strip("/")
        return "https://" + u.hostname + quote(location, safe="/") + ".json?shallow=true"
    if kind in ("storage_list", "storage_metadata"):
        bucket = target.removeprefix("gs://").rstrip("/")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,220}[a-z0-9]", bucket):
            raise ValueError("Provide the exact bucket name, not a download URL/token")
        endpoint = "https://firebasestorage.googleapis.com/v0/b/" + quote(bucket, safe="") + "/o"
        if kind == "storage_metadata":
            if not path.strip("/"):
                raise ValueError("An exact known object path is required")
            return endpoint + "/" + quote(path.strip("/"), safe="")
        return endpoint + "?" + urlencode({"maxResults": "1", "prefix": path.strip("/")})
    if kind in ("firestore", "firestore_collection"):
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", target):
            raise ValueError("Provide the exact textual Firebase project ID")
        parts = path.strip("/").split("/")
        expected = 1 if kind == "firestore_collection" else 0
        if not path or len(parts) % 2 != expected or any(not p or p in (".", "..") for p in parts):
            raise ValueError("Provide an exact known document path: collection/document")
        endpoint = "https://firestore.googleapis.com/v1/projects/" + target + "/databases/(default)/documents/" + quote(path.strip("/"), safe="/")
        return endpoint + "?pageSize=1" if kind == "firestore_collection" else endpoint
    raise ValueError("Unsupported operation")

def check_firebase(kind, target, path="", *, page_token=None):
    url = target_url(kind, target, path)
    if page_token is not None:
        if kind != "storage_list" or not isinstance(page_token, str) or len(page_token) > 4096:
            raise ValueError("Invalid pagination token")
        url += "&" + urlencode({"pageToken": page_token})
    evidence = {"checked_at": datetime.now(timezone.utc).isoformat(), "operation": kind,
                "endpoint": url, "method": "GET", "authenticated": False,
                "outcome": "inconclusive", "scope": "Only this exact path/operation. Denial does not prove other paths protected. Writes and file-content downloads not tested."}
    try:
        try:
            response = build_opener(NoRedirect).open(Request(url, headers={"User-Agent": "AndroidSecurityScanner/1.0"}), timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            evidence["http_status"] = response.code
            raw = response.read(16385)
            evidence["content_type"] = response.headers.get("Content-Type")
        evidence["response_truncated"] = len(raw) > 16384
        evidence["response_body"] = raw[:16384].decode("utf-8", "replace")
        payload = json.loads(evidence["response_body"])
        error = payload.get("error") if isinstance(payload, dict) else None
        evidence["reason"] = error
        if evidence["http_status"] == 200 and not error and not evidence["response_truncated"]:
            valid = (kind == "rtdb" or
                     kind == "storage_list" and isinstance(payload, dict) and any(k in payload for k in ("items", "prefixes", "nextPageToken")) or
                     kind == "storage_metadata" and isinstance(payload, dict) and "name" in payload and "bucket" in payload or
                     kind == "firestore" and isinstance(payload, dict) and "name" in payload or
                     kind == "firestore_collection" and isinstance(payload, dict) and ("documents" in payload or payload == {}))
            if kind == "storage_list" and payload == {}:
                valid = True
            if valid:
                evidence["outcome"] = "anonymous_operation_allowed"
                evidence["interpretation"] = ("Anonymous read allowed at an empty location; no existing records demonstrated." if payload is None else
                    "Anonymous operation succeeded at the selected path. Public access may be intentional; review sensitivity and rules.")
        elif evidence["http_status"] in (401, 403):
            evidence["outcome"] = "anonymous_operation_denied"
        elif evidence["http_status"] == 404:
            evidence["outcome"] = "not_found_or_unavailable"
    except (OSError, ValueError):
        evidence["reason"] = "Network/TLS failure, oversized or unreadable JSON. No safety conclusion."
    return evidence


def discover_targets(apis):
    """Use observed configuration/URLs only; never guess resource names."""
    from urllib.parse import unquote
    facts = apis.get("firebase") or {}
    found = []
    def add(kind, target, path, source):
        try:
            endpoint = target_url(kind, target, path)
        except (ValueError, TypeError):
            return
        if not any(item["endpoint"] == endpoint for item in found):
            found.append({"kind": kind, "target": target, "path": path,
                          "source": source, "endpoint": endpoint})
    for field, kind in (("database_urls", "rtdb"), ("storage_buckets", "storage_list")):
        values = facts.get(field) or []
        for value in ([values] if isinstance(values, str) else values):
            add(kind, str(value), "", "firebase." + field)
    for item in list(apis.get("endpoints") or []) + list(apis.get("config") or []):
        value = str(item.get("url") or item.get("value") or "")
        source = str(item.get("places") or item.get("locations") or "Extracted app literal")
        try:
            parsed = urlsplit(value)
            host = parsed.hostname or ""
            if host.endswith((".firebaseio.com", ".firebasedatabase.app")):
                add("rtdb", value.split("?")[0].split("#")[0], "", source)
            elif host == "firebasestorage.googleapis.com":
                match = re.fullmatch(r"/v0/b/([^/]+)/o(?:/(.+))?", parsed.path)
                if match:
                    bucket = unquote(match[1])
                    add("storage_list", bucket, "", source)
                    if match[2]:
                        add("storage_metadata", bucket, unquote(match[2]), source)
            elif value.startswith("gs://"):
                bucket, _, path = value[5:].partition("/")
                add("storage_list", bucket, "", source)
                if path:
                    add("storage_metadata", bucket, path, source)
            elif host == "firestore.googleapis.com":
                match = re.fullmatch(r"/v1/projects/([^/]+)/databases/\(default\)/documents/(.+)", parsed.path)
                if match:
                    observed_path = unquote(match[2])
                    kind = "firestore" if len(observed_path.strip("/").split("/")) % 2 == 0 else "firestore_collection"
                    add(kind, match[1], observed_path, source)
        except ValueError:
            continue
    return found


def check_storage_pages(target, path="", max_pages=5):
    """Bounded metadata listing; retain evidence for every actual request."""
    if not 1 <= max_pages <= 20:
        raise ValueError("Page budget must be between 1 and 20")
    pages, token, seen = [], None, set()
    complete = False
    for _ in range(max_pages):
        result = check_firebase("storage_list", target, path, page_token=token)
        pages.append(result)
        if result["outcome"] != "anonymous_operation_allowed":
            break
        payload = json.loads(result["response_body"])
        token = payload.get("nextPageToken")
        if not token:
            complete = True
            break
        if token in seen:
            break
        seen.add(token)
    return {"operation": "storage_list_pages", "target": target, "path": path,
            "outcome": pages[0]["outcome"], "pages_checked": len(pages),
            "listing_complete": complete, "more_pages_available": bool(token),
            "scope": "Listing metadata only; no proof of file content access, write access or global safety.",
            "results": pages}


def check_storage_content(bucket, path):
    """Prove bounded anonymous content access to an exact known object."""
    import hashlib
    url = target_url("storage_metadata", bucket, path) + "?alt=media"
    evidence = {"checked_at": datetime.now(timezone.utc).isoformat(),
                "operation": "storage_content", "endpoint": url, "method": "GET",
                "authenticated": False, "request_range": "bytes=0-0",
                "outcome": "inconclusive", "scope": "One known object, at most one retained byte; no write or global database access claim."}
    try:
        request = Request(url, headers={"Range": "bytes=0-0", "Accept-Encoding": "identity",
                                       "User-Agent": "AndroidSecurityScanner/1.0"})
        try:
            response = build_opener(NoRedirect).open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            code = response.code
            evidence.update(http_status=code, content_type=response.headers.get("Content-Type"),
                            content_range=response.headers.get("Content-Range"),
                            content_length=response.headers.get("Content-Length"))
            raw = response.read(1 if code in (200, 206) else 4096)
        if code in (200, 206) and raw:
            evidence.update(outcome="anonymous_content_read_confirmed", bytes_retained=len(raw),
                            sample_sha256=hashlib.sha256(raw).hexdigest(),
                            interpretation="Actual content byte returned without auth or download token. Public access may be intentional; review file sensitivity.")
        elif code in (401, 403):
            evidence["outcome"] = "anonymous_content_read_denied"
        elif code == 402:
            evidence["outcome"] = "billing_blocked_inconclusive"
        elif code == 404:
            evidence["outcome"] = "not_found_or_unavailable"
        else:
            evidence["reason"] = "No content byte demonstrated; empty file, range rejection or unexpected response."
        if code not in (200, 206):
            evidence["response_body"] = raw.decode("utf-8", "replace")
            try:
                evidence["provider_reason"] = json.loads(evidence["response_body"]).get("error", {}).get("message")
            except (ValueError, AttributeError):
                pass
    except OSError:
        evidence["reason"] = "Network/TLS failure; no conclusion."
    return evidence


def check_discovered_contents(listing, max_objects=5):
    """Check only object names actually returned by successful listing pages."""
    if not 1 <= max_objects <= 20:
        raise ValueError("Object budget must be between 1 and 20")
    bucket = listing["target"]
    names = []
    for page in listing.get("results", []):
        if page.get("outcome") != "anonymous_operation_allowed":
            continue
        for item in json.loads(page["response_body"]).get("items", []):
            if isinstance(item, dict) and item.get("bucket") == bucket and isinstance(item.get("name"), str):
                if item["name"] not in names:
                    names.append(item["name"])
    return {"operation": "discovered_content_checks", "target": bucket,
            "outcome": "see_per_object_results", "objects_discovered": len(names),
            "objects_checked": min(len(names), max_objects),
            "objects_skipped_by_budget": max(0, len(names)-max_objects),
            "results": [check_storage_content(bucket, name) for name in names[:max_objects]]}
