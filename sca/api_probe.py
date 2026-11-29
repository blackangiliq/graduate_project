"""Bounded anonymous GET probes of addresses observed in an application.

Discovery is a plan, not proof of ownership or of an API. No credentials, cookies,
redirects, crawling, private addresses, or mutating operations are used.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from . import firebase_check

DEFAULT_LIMIT = 40
MAX_LIMIT = 200
DEFAULT_BYTES = 32768
SCOPE = "One anonymous GET at the displayed URL, from this network and time; returned rows are not a database total. HTTP success alone does not establish a private-data breach."
_ACTION = re.compile(r"(?i)(?:^|[/_.-])(?:delete|remove|destroy|logout|signout|transfer|payment|pay|purchase|checkout|order|create|update|insert|set|send|submit|register|signup|login|signin|auth|authenticate|verify|reset|revoke|unsubscribe|subscribe|cancel|activate|deactivate|upload|download|export|execute|trigger|generate|recover|recovery)(?:[/_.-]|$)")
_ASSET = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|svg|ico|mp[34]|pdf|zip|apk|aab|js|css|woff2?|ttf|xml|xsd|dtd|crl|pem|crt|html?)(?:$|/)")
_TEMPLATE = re.compile(r"[{}<>$*\\\s]|%[sd]|%[0-9]*\$|\.\.\.|\[|\]")
_SDK = ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "firebaseapp.com",
        "firebase.com", "firebase.google.com", "amazonaws.com", "amazonwebservices.com", "cloud-aws.com",
        "facebook.com", "facebook.net", "fbcdn.net", "instagram.com", "twitter.com", "x.com",
        "youtube.com", "youtu.be", "onesignal.com", "appsflyer.com", "adjust.com", "adjust.io",
        "branch.io", "sentry.io", "crashlytics.com", "doubleclick.net", "app-measurement.com",
        "googlesyndication.com", "googletagmanager.com", "googletagservices.com", "unity3d.com",
        "unity.com", "applovin.com", "vungle.com", "adcolony.com", "startappservice.com",
        "mapbox.com", "mapbox.cn", "openstreetmap.org", "bing.com", "microsoft.com", "apple.com",
        "github.com", "github.io", "githubusercontent.com", "gitlab.com", "stackoverflow.com",
        "w3.org", "apache.org", "ietf.org", "rfc-editor.org", "schema.org", "xml.org", "slf4j.org",
        "dart.dev", "flutter.dev", "flutter.io", "android.com", "android.org", "kotlinlang.org",
        "mozilla.org", "openssl.org", "letsencrypt.org", "digicert.com", "globalsign.com",
        "verisign.com", "sectigo.com", "comodoca.com", "example.com", "example.org", "example.net",
        "cloud.adc-e.uk", "aomedia.org", "dashif.org", "webrtc.org", "tizen.org", "androidplatform.net",
        "moengage.com", "rudderlabs.com", "rudderstack.com", "posthog.com", "sentry-cdn.com",
        "adjust.cn", "adjust.net.in", "rive.app", "bit.ly", "goo.gl", "t.co", "zaincash.iq",
        "videosdk.live", "braze.com", "plotline.so", "recaptcha.net", "ipify.org", "tilestream.net")


def _domain(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def endpoint_id(url, operation="GET"):
    return "ep_" + hashlib.sha256((operation + "|" + url).encode()).hexdigest()[:20]


def canonical_url(value):
    """Remove every query/fragment before planning: no embedded auth is replayed."""
    value = str(value or "").strip()
    if "://" not in value and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/?", value):
        value = "https://" + value
    try:
        u = urlsplit(value)
        host = (u.hostname or "").lower().encode("idna").decode("ascii")
        if not host or u.scheme.lower() not in ("http", "https"):
            return value.split("?", 1)[0].split("#", 1)[0], "Not an absolute HTTP(S) URL."
        if u.username or u.password:
            return urlunsplit((u.scheme, host, u.path, "", "")), "Embedded URL credentials are excluded."
        port = u.port
        netloc = ("[" + host + "]") if ":" in host else host
        if port and port != (443 if u.scheme == "https" else 80):
            netloc += ":" + str(port)
        return urlunsplit((u.scheme.lower(), netloc, u.path or "/", "", "")), ""
    except (ValueError, UnicodeError):
        return value.split("?", 1)[0].split("#", 1)[0], "Malformed URL."


def skip_reason(url, item=None):
    item = item or {}
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return "Malformed URL or network port."
    host, path = (u.hostname or "").lower(), unquote(u.path)
    if item.get("category") in ("sdk", "local", "api", "webhook", "tunnel"):
        return "Known third-party API, SDK, local, webhook, or tunnel address; use its dedicated checker or manual review."
    if item.get("host_only"):
        return "Bare hostname/symbol has no observed HTTP scheme; no destination is inferred."
    if u.scheme not in ("http", "https") or not host:
        return "An absolute HTTP(S) URL is required."
    if item.get("requires_runtime_resolution") or _TEMPLATE.search(url):
        return "Template or unresolved runtime address; no guessed substitution."
    if port not in (None, 80, 443):
        return "Nonstandard network port excluded from automatic probes."
    if host == "localhost" or "." not in host or ".private." in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
        return "Local, private, or non-public hostname."
    try:
        if not ipaddress.ip_address(host).is_global:
            return "Private, local, reserved, or metadata-service address."
    except ValueError:
        if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
            return "Malformed or unresolved hostname."
    if any(_domain(host, suffix) for suffix in _SDK) or re.search(r"(?:^|\.)(?:amazonaws|amazonwebservices|cloud-aws)\.", host):
        return "Generic SDK, provider, documentation, social, or telemetry address; app ownership is not established."
    if re.match(r"(?i)^(?:opendocs|docs?|developer|schemas?|crl|ocsp|telemetry|analytics|tracking|ads?|cdn|static)\.", host):
        return "Documentation, static content, certificate, or telemetry host."
    if _ACTION.search(path):
        return "Action-looking path excluded even when GET is possible."
    if _ASSET.search(path) or re.search(r"(?i)/(?:docs?|swagger|openapi|schemas?|oauth|authorize|webhooks?|callback)(?:/|$)", path):
        return "Asset, documentation/schema, authentication, or webhook path."
    if any(len(part) > 64 or re.fullmatch(r"[A-Za-z0-9_-]{36,}|[a-fA-F0-9]{20,}", part) for part in path.split("/")):
        return "Opaque path identifier could contain a credential; manual review required."
    return ""


def _source(item):
    locs = item.get("locations") or []
    if not locs and item.get("file"):
        locs = [{"file": item["file"], "line": item.get("line", 0)}]
    return ", ".join("%s:%s" % (loc.get("file", ""), loc.get("line", 0))
                     for loc in locs[:3] if isinstance(loc, dict)) or str(item.get("source") or "Extracted application string")


def _api_context(url, item):
    """Positive evidence avoids treating every bundled web link as an app API."""
    if item.get("explicit_call") or item.get("explicit_base"):
        return True
    u = urlsplit(url)
    return bool(re.match(r"(?i)^(?:api|apis|api-[a-z0-9-]+|[a-z0-9-]+-api)\.", u.hostname or "")
                or re.search(r"(?i)/(?:api|rest|graphql|rpc|v[0-9]+)(?:/|$)|/admin-ajax\.php$", u.path))


def plan_targets(apis, *, enumerate_paths=False, max_targets=DEFAULT_LIMIT, coverage=None):
    """All candidates remain visible, including exclusions and the explicit budget cap."""
    if not isinstance(max_targets, int) or isinstance(max_targets, bool) or not 1 <= max_targets <= MAX_LIMIT:
        raise ValueError("max_targets must be from 1 to %s" % MAX_LIMIT)
    targets, seen, bases, bindings = [], {}, {}, []

    def add(url, item=None, *, provenance="observed", reason="", kind="api", **extra):
        item = item or {}
        url, invalid = canonical_url(url)
        operation = extra.get("firebase_kind", "GET")
        ident = endpoint_id(url, operation)
        if ident in seen:
            previous = seen[ident]
            if (not reason and not invalid and not skip_reason(url, item)
                    and str(previous.get("skip_reason", "")).startswith(("No explicit GET", "Bare hostname"))):
                targets.remove(previous)
            else:
                return
        target = {"id": ident, "url": url, "method": "GET", "kind": kind,
                  "provenance": provenance, "source": _source(item),
                  "priority": 0 if item.get("explicit_call") else 1 if re.search(r"(?i)(?:https?://api\.|/api(?:/|$))", url) else 2,
                  **extra}
        why = reason or invalid or (skip_reason(url, item) if kind == "api" else "")
        if why:
            target["skip_reason"] = why
        targets.append(target)
        seen[ident] = target
        return target

    firebase_coverage = {}
    try:
        firebase = firebase_check.discover_targets(apis, enumerate_paths=enumerate_paths, candidate_limit=100,
                                                   coverage=firebase_coverage)
    except (ValueError, TypeError):
        firebase = []
    firebase_hosts = set()
    if coverage is not None:
        coverage["firebase"] = {k: v for k, v in firebase_coverage.items() if k != "excluded"}
        coverage["inventory_truncated"] = apis.get("truncated", {})
    for f in firebase + firebase_coverage.get("excluded", []):
        url = f.get("endpoint") or firebase_check.target_url(f["kind"], f["target"], f.get("path", ""))
        firebase_hosts.add(urlsplit(url).hostname)
        reason = "Known map SDK shared bucket; app ownership is not established." if str(f.get("target", "")).startswith("ge-map-overlays.") else f.get("skip_reason", "")
        add(url, f, kind="firebase", provenance="guessed" if f.get("candidate") else "observed",
            reason=reason, firebase_kind=f["kind"], firebase_target=f["target"], firebase_path=f.get("path", ""),
            **({"budget_excluded": True} if f.get("budget_excluded") else {}))
    endpoints = [e for e in apis.get("endpoints", []) if isinstance(e, dict)]
    for config in list(apis.get("config", [])) + list(apis.get("env", [])):
        if not isinstance(config, dict):
            continue
        label = str(config.get("name") or config.get("key") or config.get("label") or "")
        value = str(config.get("value") or "")
        if re.search(r"(?i)(?:api|base|backend|server)[_-]?(?:url|uri|host|endpoint)|(?:url|uri)[_-]?(?:api|base|backend|server)", label) and value.startswith(("http://", "https://")):
            endpoints.insert(0, {**config, "url": value, "explicit_base": True})
    # Explicit app HTTP calls rank before generic strings. Only safe GET calls qualify.
    for call in apis.get("calls", []):
        if not isinstance(call, dict):
            continue
        value = call.get("url") or call.get("target")
        if isinstance(value, str) and value.startswith(("https://", "http://")):
            endpoints.insert(0, {**call, "url": value,
                "explicit_call": str(call.get("method") or "").upper() in ("GET", "HEAD"),
                "explicit_base": call.get("kind") == "base_url" or str(call.get("method") or "").upper() == "BASE",
                "locations": [{"file": call.get("file", ""), "line": call.get("line", 0)}],
                "non_get": str(call.get("method") or "GET").upper() not in ("GET", "HEAD", "-", "BASE")})
    for e in endpoints:
        url, invalid = canonical_url(e.get("url"))
        if invalid:
            add(url, e, reason=invalid)
            continue
        if urlsplit(url).hostname in firebase_hosts or re.search(r"\.(?:firebaseio\.com|firebasedatabase\.app)(?:/|$)", url):
            continue  # the exact provider-validated helper owns these resources
        context = _api_context(url, e)
        reason = ("Observed non-GET operation excluded from read probes." if e.get("non_get") else
                  skip_reason(url, e) or ("No explicit GET, API/base configuration, API hostname, or API path context; bundled web link requires manual review." if not context else ""))
        target = add(url, e, reason=reason)
        if target and not target.get("skip_reason"):
            u = urlsplit(url)
            origin = urlunsplit((u.scheme, u.netloc, "/", "", ""))
            bases.setdefault(origin, e)
            if e.get("explicit_base"):
                bindings.append((url, e))
    # Root origin checks are derived from observed addresses, not guessed new hosts.
    for base, e in bases.items():
        add(base, e, provenance="derived")
    # Bind a relative path only to one same-file app origin; do not cross-product hosts.
    for item in apis.get("paths", []):
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        files = {loc.get("file") for loc in item.get("locations", []) if isinstance(loc, dict)
                 and not re.search(r"(?i)(?:\.so|\.dex|\.strings|strings\.txt|native[_/-]|_decoded_literals/)", str(loc.get("file", "")))}
        matches = list(dict.fromkeys(base for base, e in bindings
                   if files & {loc.get("file") for loc in e.get("locations", []) if isinstance(loc, dict)}))
        if len(matches) == 1 and not path.startswith(("//", "http:", "https:")) and "\\" not in path:
            resolved = urljoin(matches[0].rstrip("/") + "/", path)
            if urlsplit(resolved).netloc == urlsplit(matches[0]).netloc:
                add(resolved, item, provenance="derived")
            else:
                add(path, item, reason="Relative path changes the observed origin; not requested.")
        else:
            add(path, item, reason="Relative path has no unique same-file base origin; not sent to a guessed host.")
    targets.sort(key=lambda t: (bool(t.get("skip_reason")), t["provenance"] == "guessed", t["priority"]))
    used = 0
    for target in targets:
        target.pop("priority", None)
        if not target.get("skip_reason"):
            if used >= max_targets:
                target["skip_reason"] = "Per-app target budget reached; this endpoint has not been tested."
                target["budget_excluded"] = True
            else:
                used += 1
    if coverage is not None:
        coverage.update(total=len(targets), eligible=used, skipped=len(targets) - used,
                        budget_excluded=sum(bool(t.get("budget_excluded")) for t in targets))
    return targets


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address, port, timeout):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def read_url(url, byte_limit=DEFAULT_BYTES):
    """DNS-validated and IP-pinned single GET; no redirects, proxies, auth, or cookies."""
    u = urlsplit(url)
    if u.username or u.password or u.fragment or u.query:
        raise ValueError("Generic anonymous probes require URLs without credentials, query strings, or fragments")
    reason = skip_reason(url)
    if reason:
        raise ValueError(reason)
    port = u.port or (443 if u.scheme == "https" else 80)
    addresses = list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)))
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("DNS resolved to a private, local, reserved, or mixed public/private address.")
    connection = (_PinnedHTTPS(u.hostname, addresses[0], port, 8) if u.scheme == "https" else
                  http.client.HTTPConnection(addresses[0], port, timeout=8))
    try:
        path = urlunsplit(("", "", u.path or "/", u.query, ""))
        connection.request("GET", path, headers={"Host": u.netloc, "Accept": "application/json, text/plain;q=0.8", "Accept-Encoding": "identity", "User-Agent": "SecureCodeAnalyzer/anonymous-bounded-check"})
        response = connection.getresponse()
        raw = response.read(byte_limit + 1)
        return {"http_status": response.status, "content_type": response.getheader("Content-Type", ""),
                "content_encoding": response.getheader("Content-Encoding", "identity"),
                "raw": raw[:byte_limit], "bytes_read": len(raw), "bytes_retained": min(len(raw), byte_limit), "truncated": len(raw) > byte_limit}
    finally:
        connection.close()


def _rows(payload):
    if payload is None or payload == {} or payload == []:
        return 0
    if isinstance(payload, list):
        return len(payload)
    if isinstance(payload, dict):
        for name in ("data", "items", "results", "records", "documents"):
            if isinstance(payload.get(name), list):
                return len(payload[name])
            if name in payload and payload[name] is None:
                return 0
        return 1  # One response object, never the number of its fields.
    return None


def _logical_error(payload):
    return isinstance(payload, dict) and (bool(payload.get("error") or payload.get("errors"))
        or payload.get("success") is False or payload.get("ok") is False
        or str(payload.get("status", "")).lower() in ("error", "failed", "not_found", "not found", "unauthorized", "forbidden"))


def _invalid_constant(value):
    raise ValueError("Non-standard JSON numeric constant")


def risk_for(status):
    level, score, reason = {
        "reachable_json": ("medium", 5.0, "Bounded JSON was anonymously readable. Review whether these records are intended public; no private-data breach is established."),
        "public_metadata": ("low", 2.0, "Only a metadata/configuration-shaped response was observed; intended public access remains to be confirmed."),
        "auth_required": ("low", 2.0, "This exact request was denied; other paths and permissions remain untested."),
        "empty": ("info", 1.0, "No records were returned within this request; this is not a global access-control verdict."),
    }.get(status, ("info", 1.0, "No data exposure conclusion can be made from this result."))
    return {"level": level, "score": score, "reason": reason}


def _base_result(target):
    return {**target, "status": "inconclusive", "attempted": False, "http_requests": 0,
            "record_count": None, "bytes_read": 0, "truncated": False, "response_text": "",
            "content_type": "", "checked_at": datetime.now(timezone.utc).isoformat(), "scope": SCOPE}


def probe_target(target, *, read_content=True, row_limit=10, byte_limit=DEFAULT_BYTES,
                 baselines=None, check=None):
    result = _base_result(target)
    if target.get("skip_reason"):
        result.update(status="skipped", reason=target["skip_reason"])
    elif target.get("kind") == "firebase":
        try:
            evidence = firebase_check.check_firebase(target["firebase_kind"], target["firebase_target"],
                target.get("firebase_path", ""), read_content=read_content, row_limit=row_limit,
                byte_limit=byte_limit, page_limit=1)
            outcome, count = evidence.get("outcome"), evidence.get("records_returned")
            status = {"anonymous_operation_allowed": "reachable_json", "anonymous_operation_denied": "auth_required",
                      "not_found": "missing", "not_found_or_unavailable": "missing", "not_tested": "skipped"}.get(outcome, "inconclusive")
            if status == "reachable_json":
                status = ("public_metadata" if evidence.get("has_data") and not evidence.get("content_read") else
                          "empty" if count == 0 else "reachable_json")
            preview = evidence.get("response_body", evidence.get("data_preview"))
            text = preview if isinstance(preview, str) else json.dumps(preview, ensure_ascii=False, indent=2) if preview is not None else ""
            reason = evidence.get("reason", "")
            if not isinstance(reason, str):
                reason = json.dumps(reason, ensure_ascii=False)
            result.update(status=status, attempted=bool(evidence.get("attempted", True)),
                http_requests=evidence.get("pages_checked", 1), http_status=evidence.get("http_status"),
                record_count=count, bytes_read=evidence.get("bytes_received", 0),
                truncated=bool(evidence.get("response_truncated")), response_text=text if read_content else "",
                content_type="application/json", reason=reason, request_url=evidence.get("endpoint", target["url"]),
                scope=evidence.get("count_scope", SCOPE), count_scope=evidence.get("count_scope", SCOPE), details=evidence,
                child_keys_returned=evidence.get("child_keys_returned"), objects_returned=evidence.get("objects_returned"),
                limit_reached=evidence.get("limit_reached", False), content_read=evidence.get("content_read", False))
        except ValueError as exc:
            result.update(status="skipped", reason=str(exc))
        except Exception as exc:
            result.update(attempted=True, http_requests=1, reason=type(exc).__name__ + ": request failed")
    else:
        try:
            # The transport does validation before opening any socket. Attempt counts
            # include network failures but exclude validation/DNS-private exclusions.
            response = read_url(target["url"], byte_limit)
            result.update({k: v for k, v in response.items() if k != "raw"})
            result.update(attempted=True, http_requests=1)
            raw = response["raw"]
            text = raw.decode("utf-8", "replace")
            result["response_text"] = text if read_content else ""
            code = response["http_status"]
            payload, parsed = None, False
            try:
                if (not response["truncated"] and "html" not in response["content_type"].lower()
                        and response.get("content_encoding", "identity").lower() in ("", "identity")):
                    payload = json.loads(text, parse_constant=_invalid_constant)
                    parsed = True
            except (ValueError, TypeError):
                pass
            if code in (401, 403):
                result.update(status="auth_required", reason="The anonymous request was refused.")
            elif code in (404, 410):
                result.update(status="missing", reason="The server reported this exact address missing.")
            elif code == 204 or 200 <= code < 300 and not raw:
                result.update(status="empty", record_count=0)
            elif 200 <= code < 300 and parsed and (payload is None or isinstance(payload, (dict, list))) and not _logical_error(payload):
                result["record_count"] = _rows(payload)
                result["count_scope"] = "Count of returned list entries, or one top-level JSON object; not fields, a database total, or proof of business records. Null and empty collections count as zero."
                result["status"] = "empty" if result["record_count"] == 0 else "reachable_json"
                # A missing-path control detects permissive SPA/proxy/soft-404 replies.
                cache = baselines if baselines is not None else {}
                u = urlsplit(target["url"])
                origin = urlunsplit((u.scheme, u.netloc, "", "", ""))
                if origin not in cache:
                    if check:
                        check()
                    control_url = origin + "/__sca_nonexistent_" + hashlib.sha256(origin.encode()).hexdigest()[:16]
                    control_attempted = True
                    try:
                        control = read_url(control_url, min(byte_limit, 8192))
                        cache[origin] = {"http_status": control["http_status"], "digest": hashlib.sha256(control["raw"]).hexdigest(), "truncated": control["truncated"]}
                    except ValueError:
                        control_attempted = False
                        cache[origin] = {"error": "Control destination validation failed"}
                    except Exception:
                        cache[origin] = {"error": "Control request inconclusive"}
                    result["http_requests"] += int(control_attempted)
                    result["baseline"] = {"url": control_url, "attempted": control_attempted, **cache[origin]}
                baseline = cache[origin]
                result["baseline_reused"] = "baseline" not in result
                if baseline.get("http_status") == code and baseline.get("digest") == hashlib.sha256(raw).hexdigest():
                    result.update(status="inconclusive", record_count=None, reason="Response matches the nonexistent-path control (soft 404 or generic fallback); no exposed record is established.")
            else:
                result["reason"] = ("JSON error envelope; HTTP 200 does not establish readable records." if _logical_error(payload) else
                    "Byte limit reached; incomplete payload cannot establish a record count." if response["truncated"] else
                    "Redirect was not followed." if 300 <= code < 400 else
                    "HTML, non-JSON, or unexpected response; reachability does not establish data exposure.")
        except ValueError as exc:
            result.update(status="skipped", reason=str(exc))
        except Exception as exc:
            result.update(attempted=True, http_requests=1, reason=type(exc).__name__ + ": request failed")
    result["risk"] = risk_for(result["status"])
    return result


def summarize(results, planned=None):
    records = list(results)
    out = {"planned": len(records) if planned is None else planned, "attempted": 0, "succeeded": 0,
           "auth_required": 0, "empty": 0, "missing": 0, "inconclusive": 0, "skipped": 0, "http_requests": 0}
    for r in records:
        out["attempted"] += int(bool(r.get("attempted")))
        out["http_requests"] += int(r.get("http_requests", int(bool(r.get("attempted")))) or 0)
        status = r.get("status")
        if status in ("reachable_json", "public_metadata"):
            out["succeeded"] += 1
        elif status in out:
            out[status] += 1
    return out
