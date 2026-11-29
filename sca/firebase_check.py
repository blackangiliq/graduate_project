"""Bounded anonymous Firebase probes; optional path candidates and content previews.

No credentials, writes, redirects or recursive crawling. Candidate names never imply
that a collection exists. Counts describe returned records, never a database total.
"""
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, quote, urlencode
from urllib.request import Request, build_opener
from urllib.error import HTTPError
from .google_key_check import NoRedirect

COMMON_PUBLIC_PATHS = ("config", "settings", "constants", "public", "app", "version",
                       "banners", "categories", "countries", "languages", "metadata",
                       "features", "translations", "maintenance", "notifications")


def _bound(name, value, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError("%s must be an integer between %d and %d" % (name, low, high))
    return value


def _invalid_json_constant(value):
    raise ValueError("Invalid JSON constant: %s" % value)

def target_url(kind, target, path=""):
    if kind == "rtdb":
        u = urlsplit(target)
        if (u.scheme != "https" or u.username or u.password or u.port or u.query or u.fragment
            or not re.fullmatch(r"[a-z0-9-]+(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)", u.hostname or "")):
            raise ValueError("Provide an exact HTTPS Firebase database URL without credentials/query")
        base = u.path.rstrip("/")
        if base.endswith(".json"):
            base = base[:-5]
        location = "/".join(part for part in (base, path.strip("/")) if part) or "/"
        if not location.startswith("/"):
            location = "/" + location
        if any(part in (".", "..") for part in location.split("/")):
            raise ValueError("Relative path segments are not allowed")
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

def check_firebase(kind, target, path="", *, page_token=None, read_content=False,
                   row_limit=10, byte_limit=32768, page_limit=1):
    """Read one exact resource, with explicit optional content/row/byte/page bounds.

    RTDB keeps shallow mode by default. Content mode uses a bounded key-ordered query.
    Firestore pagination stays on the validated endpoint and shares one total row and
    byte budget. Storage's existing metadata/content helpers remain separate.
    """
    if not isinstance(read_content, bool):
        raise ValueError("read_content must be true or false")
    _bound("row_limit", row_limit, 1, 100)
    _bound("byte_limit", byte_limit, 256, 262144)
    _bound("page_limit", page_limit, 1, 3)
    budget = byte_limit if read_content else min(byte_limit, 16384)
    first = _check_firebase_page(kind, target, path, page_token=page_token,
                                 read_content=read_content, row_limit=row_limit,
                                 byte_limit=budget)
    if not read_content or kind != "firestore_collection" or page_limit == 1:
        return first
    pages = [first]
    rows, remaining_bytes = first.get("records_returned") or 0, budget - first.get("bytes_received", 0)
    token, seen = first.get("next_page_token"), set()
    while (len(pages) < page_limit and first["outcome"] == "anonymous_operation_allowed"
           and token and token not in seen and rows < row_limit and remaining_bytes >= 256):
        seen.add(token)
        page = _check_firebase_page(kind, target, path, page_token=token,
                                    read_content=True, row_limit=row_limit - rows,
                                    byte_limit=remaining_bytes)
        pages.append(page)
        remaining_bytes -= page.get("bytes_received", 0)
        rows += page.get("records_returned") or 0
        token = page.get("next_page_token")
        if page["outcome"] != "anonymous_operation_allowed":
            break
    result = dict(first)
    result.update(results=pages, pages_checked=len(pages), records_returned=rows,
                  bytes_received=sum(page.get("bytes_received", 0) for page in pages),
                  items=[item for page in pages for item in page.get("items", [])],
                  has_data=rows > 0, content_read=rows > 0,
                  next_page_available=bool(token), next_page_token=token,
                  limit_reached=bool(token) or any(p.get("limit_reached") for p in pages),
                  partial_failure=any(p["outcome"] != "anonymous_operation_allowed" for p in pages),
                  rows_truncated=any(p.get("rows_truncated") for p in pages),
                  response_truncated=any(p.get("response_truncated") for p in pages))
    result["data_preview"] = result["items"]
    result["count_scope"] = "Returned documents across the displayed pages only; not the collection total."
    return result


def _check_firebase_page(kind, target, path, *, page_token, read_content, row_limit, byte_limit):
    url = target_url(kind, target, path)
    if read_content and kind == "rtdb":
        url = url.split("?", 1)[0] + "?" + urlencode({"orderBy": '"$key"', "limitToFirst": row_limit})
    elif read_content and kind == "firestore_collection":
        url = url.split("?", 1)[0] + "?" + urlencode({"pageSize": row_limit})
    if page_token is not None:
        if kind not in ("storage_list", "firestore_collection") or not isinstance(page_token, str) or not page_token or len(page_token) > 4096:
            raise ValueError("Invalid pagination token")
        url += "&" + urlencode({"pageToken": page_token})
    evidence = {"checked_at": datetime.now(timezone.utc).isoformat(), "operation": kind,
                "endpoint": url, "method": "GET", "authenticated": False,
                "outcome": "inconclusive", "read_content": read_content,
                "row_limit": row_limit, "byte_limit": byte_limit, "pages_checked": 1,
                "records_returned": None, "items": [], "has_data": False,
                "content_read": False, "limit_reached": False, "next_page_available": False,
                "count_scope": "Only records returned at this exact path; not a database or collection total.",
                "scope": "Only this exact path/operation. Denial does not prove other paths protected. No writes or recursive crawling. Storage file-content downloads not tested here."}
    try:
        try:
            response = build_opener(NoRedirect).open(Request(url, headers={"User-Agent": "AndroidSecurityScanner/1.0"}), timeout=15)
        except HTTPError as exc:
            response = exc
        with response:
            evidence["http_status"] = response.code
            raw = response.read(byte_limit + 1)
            evidence["content_type"] = response.headers.get("Content-Type")
        evidence["bytes_received"] = len(raw)
        evidence["response_truncated"] = len(raw) > byte_limit
        evidence["limit_reached"] = evidence["response_truncated"]
        evidence["response_body"] = raw[:byte_limit].decode("utf-8", "replace")
        if evidence["http_status"] in (401, 403):
            evidence["outcome"] = "anonymous_operation_denied"
        elif evidence["http_status"] == 404:
            evidence["outcome"] = "not_found_or_unavailable"
        if "html" in (evidence["content_type"] or "").lower():
            evidence["reason"] = "Unexpected HTML response; no Firebase data demonstrated."
            return evidence
        payload = json.loads(evidence["response_body"], parse_constant=_invalid_json_constant)
        error = payload.get("error") if isinstance(payload, dict) else None
        evidence["reason"] = error
        if evidence["http_status"] == 200 and not (isinstance(payload, dict) and "error" in payload) and not evidence["response_truncated"]:
            valid = (kind == "rtdb" or
                     kind == "storage_list" and isinstance(payload, dict) and any(k in payload for k in ("items", "prefixes", "nextPageToken")) or
                     kind == "storage_metadata" and isinstance(payload, dict) and "name" in payload and "bucket" in payload or
                     kind == "firestore" and isinstance(payload, dict) and "name" in payload or
                     kind == "firestore_collection" and isinstance(payload, dict) and
                     (isinstance(payload.get("documents"), list) or payload == {} or
                      set(payload) == {"nextPageToken"}))
            if kind == "storage_list" and payload == {}:
                valid = True
            if valid:
                evidence["outcome"] = "anonymous_operation_allowed"
                _returned_data(evidence, kind, payload, row_limit, read_content)
                if evidence["outcome"] != "anonymous_operation_allowed":
                    return evidence
                evidence["interpretation"] = ("Anonymous read allowed at an empty location; no existing records demonstrated." if payload is None else
                    "Anonymous operation succeeded at the selected path. Public access may be intentional; review sensitivity and rules.")
                if not evidence["has_data"]:
                    evidence["interpretation"] = "Anonymous operation allowed, but zero existing records returned. A guessed collection/path is not proven to exist."
        elif evidence["http_status"] in (401, 403):
            evidence["outcome"] = "anonymous_operation_denied"
        elif evidence["http_status"] == 404:
            evidence["outcome"] = "not_found_or_unavailable"
    except (OSError, ValueError):
        evidence["reason"] = "Network/TLS failure, oversized or unreadable JSON. No safety conclusion."
    return evidence


def _returned_data(evidence, kind, payload, row_limit, read_content):
    """Count actual returned records, separating shallow child keys from content."""
    if kind == "rtdb":
        pairs = (list(payload.items()) if isinstance(payload, dict) else
                 [(str(i), v) for i, v in enumerate(payload) if v is not None] if isinstance(payload, list) else
                 [] if payload is None else [("", payload)])
        evidence["has_data"] = bool(pairs)
        if not read_content and isinstance(payload, (dict, list)):
            evidence.update(records_returned=0, child_keys_returned=len(pairs),
                            data_preview=payload,
                            count_scope="Shallow child names only; no record contents retrieved.")
            return
        kept = pairs[:row_limit]
        evidence.update(records_returned=len(kept), items=[{"key": k, "value": v} for k, v in kept],
                        content_read=bool(kept), data_preview={k: v for k, v in kept},
                        limit_reached=len(pairs) >= row_limit,
                        rows_truncated=len(pairs) > row_limit)
        if len(pairs) > row_limit:
            evidence["response_body"] = json.dumps(evidence["data_preview"], ensure_ascii=False)
        evidence["count_scope"] = "Returned immediate child records (or one scalar), not recursive rows or database total. Reaching the row limit does not prove more rows exist."
    elif kind == "firestore_collection":
        documents = payload.get("documents", [])
        if any(not isinstance(doc, dict) or not isinstance(doc.get("name"), str) for doc in documents):
            evidence.update(outcome="inconclusive", reason="Unexpected Firestore document structure.")
            return
        kept = documents[:row_limit] if read_content else documents[:1]
        token = payload.get("nextPageToken")
        valid_token = token if isinstance(token, str) and len(token) <= 4096 else None
        evidence.update(records_returned=len(kept), items=kept, data_preview=kept,
                        has_data=bool(kept), content_read=bool(kept),
                        next_page_available=bool(valid_token), next_page_token=valid_token,
                        limit_reached=bool(valid_token) or len(documents) > len(kept),
                        rows_truncated=len(documents) > len(kept))
        if len(documents) > len(kept):
            evidence["response_body"] = json.dumps({"documents": kept, **({"nextPageToken": valid_token} if valid_token else {})}, ensure_ascii=False)
    elif kind == "firestore":
        evidence.update(records_returned=1, items=[payload], data_preview=payload,
                        has_data=True, content_read=True)
    elif kind == "storage_list":
        items = payload.get("items", [])
        evidence.update(records_returned=0, objects_returned=len(items) if isinstance(items, list) else 0,
                        data_preview=payload, has_data=bool(items or payload.get("prefixes")),
                        next_page_available=bool(payload.get("nextPageToken")),
                        count_scope="Storage object metadata only; zero database records or file contents read.")
    else:
        evidence.update(records_returned=0, objects_returned=1, has_data=True,
                        data_preview=payload, count_scope="One object's metadata only; no file contents read.")


def discover_targets(apis, *, enumerate_paths=False, candidate_limit=30, coverage=None):
    """Observed resources first; opt-in bounded public/config path candidates.

    Project IDs must be observed as explicit configuration or Firestore URLs. An RTDB
    hostname or arbitrary API path is never assumed to identify a Firestore project.
    Every guessed path is labeled; a successful empty response does not make it real.
    """
    from urllib.parse import unquote
    if not isinstance(enumerate_paths, bool):
        raise ValueError("enumerate_paths must be true or false")
    if coverage is not None and not isinstance(coverage, dict):
        raise ValueError("coverage must be a dictionary")
    _bound("candidate_limit", candidate_limit, 1, 100)
    facts = apis.get("firebase") or {}
    found, projects, databases, excluded = [], [], [], []
    seen, by_provenance = set(), {}
    def project(value):
        if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", value) and value not in projects:
            projects.append(value)
    for value in (facts.get("project_ids") or []) if isinstance(facts.get("project_ids"), list) else []:
        project(value)
    project(facts.get("project_id"))
    def add(kind, target, path, source, provenance="observed"):
        try:
            endpoint = target_url(kind, target, path)
        except (ValueError, TypeError):
            return
        if endpoint not in seen:
            seen.add(endpoint)
            by_provenance[provenance] = by_provenance.get(provenance, 0) + 1
            item = {"kind": kind, "target": target, "path": path,
                    "source": source, "endpoint": endpoint, "provenance": provenance,
                    "candidate": provenance == "wordlist", "existence": "unknown_until_read"}
            if len(found) < candidate_limit:
                found.append(item)
            elif coverage is not None:
                excluded.append({**item, "skip_reason": "Firebase candidate budget reached; this resource was not tested.",
                                 "budget_excluded": True})
        if kind == "rtdb":
            parsed = urlsplit(target)
            origin = "https://" + parsed.hostname
            if origin not in databases:
                databases.append(origin)
    for field, kind in (("database_urls", "rtdb"), ("storage_buckets", "storage_list")):
        values = facts.get(field) or []
        for value in ([values] if isinstance(values, str) else values):
            add(kind, str(value), "", "firebase." + field, "config")
    for item in list(apis.get("endpoints") or []) + list(apis.get("config") or []) + list(apis.get("calls") or []):
        if not isinstance(item, dict):
            continue
        value = str(item.get("url") or item.get("value") or item.get("target") or "")
        source = str(item.get("places") or item.get("locations") or
                     ("%s:%s" % (item["file"], item.get("line", 0)) if item.get("file") else
                      "Extracted app literal"))
        if item.get("label") == "Firebase project ID":
            project(value)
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
                    project(match[1])
                    observed_path = unquote(match[2])
                    kind = "firestore" if len(observed_path.strip("/").split("/")) % 2 == 0 else "firestore_collection"
                    add(kind, match[1], observed_path, source)
        except ValueError:
            continue
    # Explicit Firebase paths supplied by an extractor, not generic /api routes.
    for item in apis.get("paths") or []:
        if not isinstance(item, dict):
            continue
        service = str(item.get("service") or "").lower()
        path = item.get("path")
        if not isinstance(path, str) or not path or "?" in path or "#" in path:
            continue
        if service in ("firestore", "cloud firestore"):
            specified = item.get("project_id")
            owners = [specified] if specified in projects else projects if len(projects) == 1 else []
            for owner in owners:
                kind = "firestore" if len(path.strip("/").split("/")) % 2 == 0 else "firestore_collection"
                add(kind, owner, path, "Extracted Firestore collection/document path", "observed")
        elif service in ("firebase realtime database", "rtdb"):
            specified = item.get("database_url")
            owners = [specified] if specified in databases else databases if len(databases) == 1 else []
            for owner in owners:
                add("rtdb", owner, path, "Extracted Firebase database reference path", "observed")
    if enumerate_paths:
        for path in COMMON_PUBLIC_PATHS:
            for database in databases:
                add("rtdb", database, path, "Common public/config path candidate; not observed", "wordlist")
            for owner in projects:
                add("firestore_collection", owner, path,
                    "Common collection candidate on an observed Firebase project; not observed", "wordlist")
            if len(found) >= candidate_limit and coverage is None:
                break
    if coverage is not None:
        coverage.update(total=len(seen), retained=len(found), excluded_count=len(excluded),
                        truncated=bool(excluded), excluded=excluded, limit=candidate_limit,
                        counts_by_provenance=by_provenance, enumerate_paths=enumerate_paths)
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
