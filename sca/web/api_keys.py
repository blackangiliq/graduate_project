"""Live key checks: the keys of a scan tested with the user's own modules
(sca.google_key_check, sca.token_check, sca.firebase_check), on request and with the user's
confirmation (authorized: true).

The client names keys by their inventory id ("k1"); the values stay on the server. The
evidence that comes back has every tested value masked. Off in hosted mode (the server
would contact the services on behalf of anyone who can reach it).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence

from datetime import datetime, timezone

from .. import firebase_check, google_key_check, keyrisk, token_check
from ..keychecks import normalize_check, summarize_checks
from ..flutter.context import APP_KINDS
from ..walker import mask_secret
from . import views
from .api_scans import entry_of, start_job
from .jobs import Job
from .routes import Request, authorized, bad_request, need, not_found, route

MAX_FIREBASE_TARGETS = 10
FIREBASE_KINDS = ("rtdb", "storage_list", "storage_metadata", "firestore",
                  "firestore_collection")


# ------------------------------------------------------------------ outcomes
def google_status(evidence: Dict[str, Any]) -> str:
    results = evidence.get("results") or []
    outcomes = [r.get("outcome") for r in results]
    accepted = [r for r in results if r.get("outcome") == "accepted_from_scanner"]
    if accepted:
        return "public_only" if all(r.get("service_id") == "firebase_config" for r in accepted) else "valid"
    if "authentication_rejected" in outcomes or any(
            google_key_check.denial_reason(r) == "invalid_key" for r in results):
        return "invalid"
    denied = [r for r in results if r.get("outcome") == "request_denied"]
    if denied:
        words = " ".join("%s %s %s" % (r.get("reason") or "", r.get("provider_error_status") or "",
                                       r.get("error_details") or "") for r in denied)
        if "not valid" in words.lower() or "API_KEY_INVALID" in words:
            return "invalid"
        return "restricted"
    return "error"


def google_summary(evidence: Dict[str, Any]) -> str:
    accepted = [r.get("service", "") for r in evidence.get("results") or []
                if r.get("outcome") == "accepted_from_scanner"]
    denied = [r.get("service", "") for r in evidence.get("results") or []
              if r.get("outcome") in ("request_denied", "authentication_rejected")]
    other = [r.get("service", "") for r in evidence.get("results") or []
              if r.get("outcome") not in ("accepted_from_scanner", "request_denied", "authentication_rejected")]
    parts = []
    if accepted:
        parts.append("accepted by %s" % ", ".join(accepted))
    if denied:
        parts.append("denied by %s" % ", ".join(denied))
    if other:
        parts.append("no conclusion for %s" % ", ".join(other))
    return ("; ".join(parts) or "no service tested").capitalize() + \
        ". No global safety verdict: each result covers one operation from this network."


TOKEN_STATUS = {"authentication_accepted": "valid", "authentication_rejected": "invalid",
                "operation_denied": "restricted", "inconclusive": "error"}


def token_summary(evidence: Dict[str, Any]) -> str:
    outcome = evidence.get("outcome", "inconclusive")
    text = {"authentication_accepted": "%s accepted the token" ,
            "authentication_rejected": "%s rejected the token",
            "operation_denied": "%s denied the identity request",
            }.get(outcome, "No conclusion from %s")
    return text % evidence.get("service", "the service") + \
        ". A rejection does not prove the token is safe."


def _services(data: Dict[str, Any]) -> List[str]:
    services = data.get("google_services", data.get("services"))
    if services is None:
        return list(google_key_check.SERVICES)
    if not isinstance(services, list) or not services or \
            any(s not in google_key_check.SERVICES for s in services):
        raise bad_request("google_services: choose from %s"
                          % ", ".join(google_key_check.SERVICES))
    return list(dict.fromkeys(services))


def _budget(data: Dict[str, Any], name: str, default: int) -> int:
    value = need(data, name, int, default=default)
    if not 1 <= value <= 20:
        raise bad_request("%s must be from 1 to 20" % name)
    return value


def test_key(entry_value: str, provider: Optional[str], services: Sequence[str]
             ) -> Dict[str, Any]:
    """One key with the checker of its provider: status, summary and redacted evidence."""
    if provider == "google":
        evidence = google_key_check.check_google_services(entry_value, services)
        return normalize_check({"status": google_status(evidence), "summary": google_summary(evidence),
                                "details": views.redact(evidence, [entry_value])})
    if provider in token_check.PROVIDERS:
        evidence = token_check.check_token(entry_value, provider)
        return normalize_check({"status": TOKEN_STATUS.get(evidence.get("outcome"), "error"),
                "summary": token_summary(evidence),
                "details": views.redact(evidence, [entry_value])})
    return {"status": "skipped", "details": {},
            "summary": "Not tested: this type needs a dedicated checker or more information. "
                       "Passwords, private keys and generic JWTs are not sent to a guessed "
                       "service."}


def firebase_run(job_targets: Sequence[Dict[str, Any]], *, read_content: bool,
                 page_limit: int, object_limit: int, check=None) -> List[Dict[str, Any]]:
    """The Firebase check of the dashboard (app_panel._config_rows) for these targets."""
    results = []
    for target in job_targets:
        if check is not None:
            check()
        try:
            if target["kind"] == "storage_list":
                result = firebase_check.check_storage_pages(target["target"],
                                                            target.get("path", ""), page_limit)
            else:
                result = firebase_check.check_firebase(target["kind"], target["target"],
                                                       target.get("path", ""))
            result["discovery_source"] = target.get("source", "")
            # Preserve the discovered identity while nested pages remain separate probes.
            result["resource_operation"] = target.get("kind")
            result["resource_endpoint"] = target.get("endpoint") or firebase_check.target_url(
                target["kind"], target["target"], target.get("path", ""))
            result.setdefault("operation", target.get("kind"))
            result.setdefault("endpoint", target.get("endpoint") or target.get("target"))
            results.append(result)
            if read_content and target["kind"] == "storage_list":
                results.append(firebase_check.check_discovered_contents(result, object_limit))
        except ValueError as error:
            results.append({"outcome": "not_tested", "reason": str(error),
                            "target": target.get("target", ""),
                            "operation": target.get("kind", "")})
    return results


def _firebase_targets(result) -> List[Dict[str, Any]]:
    apis = views.apis_of(result) or {}
    try:
        return firebase_check.discover_targets(apis)
    except Exception:            # noqa: BLE001
        return []


# ------------------------------------------------------------------ every key gets a result
LIVE_SUMMARY = {
    "valid": "Works: %s accepted the key (%s).",
    "public_only": "%s returned public token metadata (%s); no broader access was demonstrated.",
    "restricted": "%s denied this operation (%s); key validity and other permissions remain unknown.",
    "invalid": "%s rejected the key (%s): revoked, expired or incomplete.",
    "error": "No conclusion from %s (%s).",
}


def _aws_secret(key: Dict[str, Any], keys: Sequence[Dict[str, Any]]) -> str:
    """The AWS secret access key written next to an access key id (same file), if any."""
    files = {str(loc.get("file")) for loc in key["item"].get("locations") or []
             if isinstance(loc, dict)}
    for other in keys:
        value = other["value"]
        if other is key or not value or len(value) != 40:
            continue
        if not re.fullmatch(r"[A-Za-z0-9/+=]{40}", value):
            continue
        places = {str(loc.get("file")) for loc in other["item"].get("locations") or []
                  if isinstance(loc, dict)}
        words = " ".join(str(other["item"].get(k) or "") for k in ("type", "service", "rule_id"))
        if places & files and re.search(r"(?i)aws|amazon|secret", words):
            return value
    return ""


def check_one(key: Dict[str, Any], keys: Sequence[Dict[str, Any]], services: Sequence[str],
              is_app: bool) -> Dict[str, Any]:
    """The live test of one key (when its provider has a read-only one) or the reason why
    not, with the danger assessment; the record that is kept with the scan."""
    item, value = key["item"], key["value"]
    hints = [str(item.get(k) or "") for k in ("rule_id", "type", "service", "advice")]
    provider = keyrisk.identify(value, hints)
    masked = mask_secret(value) if value else str(item.get("value") or "")
    details: Dict[str, Any] = {}
    status, summary = "not_testable", ""
    from ..engines.public_client_keys import identify_public_client_key
    from ..engines.public_fixtures import identify_public_fixture
    if item.get("dismissed"):
        summary = "Not tested: the reviewer dismissed this finding."
    elif not value:
        summary = ("Not tested: the scan kept only the masked value. Scan the project again "
                   "to test it.")
    elif identify_public_client_key(value):
        summary = "Not tested: this exact value is a documented public SDK initialization key, not an app-owned secret."
    elif identify_public_fixture(value):
        summary = "Not tested: exact known public SDK test fixture. No external request; review whether runtime trust/signing uses it."
    elif value.startswith("AIza") and not views.GOOGLE_KEY.fullmatch(value):
        summary = "Not tested: candidate does not have the complete Google API key format. No external request."
    elif provider is not None and provider.delegate == "google":
        tested = test_key(value, "google", services)
        status, summary, details = tested["status"], tested["summary"], tested["details"]
    elif provider is not None and provider.delegate == "token" \
            and token_check.detect_provider(value):
        tested = test_key(value, token_check.detect_provider(value), services)
        status, summary, details = tested["status"], tested["summary"], tested["details"]
    elif provider is not None and provider.id == "aws":
        secret = _aws_secret(key, keys)
        if secret:
            details = views.redact(keyrisk.aws_check(value, secret), [value, secret])
            status = details.get("status", "error")
            summary = LIVE_SUMMARY.get(status, "%s %s") % (provider.name, details["operation"])
        else:
            summary = provider.no_check[0]
    elif provider is not None and provider.check is not None:
        details = views.redact(keyrisk.live_check(value, provider), [value])
        status = details.get("status", "error")
        summary = LIVE_SUMMARY.get(status, "%s %s") % (provider.name, provider.check.what)
        if details.get("reason") and status == "error":
            summary += " " + str(details["reason"])
    else:
        assessed = keyrisk.assess(item, None, is_app=is_app, value=value)
        summary = assessed["no_check"][0] or "Not tested live."
    if status == "skipped":
        status = "not_testable"
    assessment = keyrisk.assess(item, {"status": status, "details": details}, is_app=is_app, value=value)
    return normalize_check({"ref": keyrisk.key_ref(item), "legacy_ref": keyrisk.legacy_key_ref(item),
            "id": key["id"], "masked": masked,
            "provider": assessment["provider"], "provider_name": assessment["provider_name"],
            "kind": str(item.get("type", "")), "service": str(item.get("service", "")),
            "status": status, "summary": summary,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "live": status in ("valid", "public_only", "restricted", "invalid", "error"),
            "details": details, "assessment": assessment})


def key_error_record(key: Dict[str, Any], *, is_app: bool = True) -> Dict[str, Any]:
    """Isolate an unexpected checker failure without echoing exception text/secrets.

    We cannot infer whether a broken checker sent a request before raising. Unknown
    request counts are explicitly marked and never fabricated as successful probes.
    """
    item, value = key["item"], key.get("value", "")
    summary = "Checker failed before usable per-request evidence was retained. Request count is unknown; other keys continue."
    assessment = keyrisk.assess(item, {"status": "error"}, is_app=is_app, value=value)
    return normalize_check({"id": key["id"], "ref": keyrisk.key_ref(item),
        "legacy_ref": keyrisk.legacy_key_ref(item), "masked": mask_secret(value) if value else "",
        "provider": assessment["provider"], "provider_name": assessment["provider_name"],
        "kind": str(item.get("type", "")), "service": str(item.get("service", "")),
        "status": "error", "summary": summary, "assessment": assessment,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "live": False,
        "request_count_known": False, "checker_failed": True,
        "details": {"outcome": "not_tested", "attempted": False, "reason": summary}})


def resource_record(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """A Firebase / backend resource check shaped as a kept result, with its danger."""
    assessment = keyrisk.assess_resource(evidence)
    identity = {"operation": evidence.get("resource_operation") or evidence.get("operation"),
                "endpoint": evidence.get("resource_endpoint") or evidence.get("endpoint") or evidence.get("target")}
    return normalize_check({"ref": keyrisk.resource_ref(identity), "legacy_ref": keyrisk.resource_ref(evidence),
            "kind": "firebase", "service": "Firebase",
            "provider": "firebase",
            "resource": keyrisk.RESOURCE_KIND.get(
                str(identity["operation"] or ""),
                ("Firebase resource", "مورد Firebase"))[0],
            "endpoint": str(identity["endpoint"] or ""),
            "status": assessment["status"], "assessment": assessment,
            "checked_at": str(evidence.get("checked_at") or ""),
            "authenticated": assessment["authenticated"], "live": True, "details": evidence})


def keep_results(request: Request, entry, records: Sequence[Dict[str, Any]],
                 resources: Sequence[Dict[str, Any]] = ()) -> bool:
    """Keep the results with the scan (and in the history when the scan is saved)."""
    with entry.lock:
        checks = dict(entry.result.key_checks or {})
        removed_refs = []
        for record in list(records) + list(resources):
            normalized = normalize_check(record)
            legacy_ref = record.get("legacy_ref")
            if legacy_ref and legacy_ref != record["ref"]:
                checks.pop(legacy_ref, None)
                removed_refs.append(legacy_ref)
            checks[record["ref"]] = {k: v for k, v in normalized.items() if k != "id"}
        entry.result.key_checks = checks
        if entry.result.scan_id and not request.state.hosted:
            try:
                return request.state.storage().update_scan(entry.result, removed_key_refs=removed_refs)
            except Exception:            # noqa: BLE001 - the results stay in memory
                return False
    return False


# ------------------------------------------------------------------ the one-button job
@route("POST", "/api/scans/<sid>/keys/test", local=True)
def test_keys(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    data = request.json()
    authorized(data)
    services = _services(data)
    wanted = data.get("keys")
    if wanted is not None and (not isinstance(wanted, list)
                               or not all(isinstance(k, str) for k in wanted)):
        raise bad_request("keys must be a list of key ids or null")
    with entry.lock:
        keys = views.inventory_keys(entry.result)
        apis = views.apis_of(entry.result) or {}
        firebase_keys = views.firebase_project_keys(apis)
        targets = _firebase_targets(entry.result)
    by_id = {k["id"]: k for k in keys}
    if wanted is not None:
        missing = [k for k in wanted if k not in by_id]
        if missing:
            raise not_found("No key %s in this scan" % ", ".join(missing))
        chosen = [by_id[k] for k in dict.fromkeys(wanted)]
    else:
        chosen = [k for k in keys if not k["item"].get("dismissed")]
    with_firebase = data.get("firebase", wanted is None)
    if not isinstance(with_firebase, bool):
        raise bad_request("firebase must be true or false")
    read_content = data.get("read_content", False)
    if not isinstance(read_content, bool):
        raise bad_request("read_content must be true or false")
    page_limit = _budget(data, "page_limit", 1)
    object_limit = _budget(data, "object_limit", 5)
    targets = targets[:MAX_FIREBASE_TARGETS] if with_firebase else []
    if not chosen and not targets:
        raise bad_request("This scan has no key or Firebase resource that can be tested.")
    is_app = (entry.result.app or {}).get("kind") in APP_KINDS or bool(apis.get("is_app"))
    del firebase_keys

    def work(job: Job) -> Dict[str, Any]:
        job.key_scan_id = entry.sid
        total = len(chosen) + len(targets)
        out: List[Dict[str, Any]] = []
        firebase: List[Dict[str, Any]] = []
        resources: List[Dict[str, Any]] = []
        secret = [k["value"] for k in chosen if k["value"]]
        job.result = {"sid": entry.sid, "keys": out, "resources": [], "firebase": [],
                      "services": services, "saved": False,
                      "counts": summarize_checks([]), "partial": True}
        for number, key in enumerate(chosen):
            job.check()
            label = "%s %s" % (key["id"], str(key["item"].get("type") or "Credential"))
            job.event("step", "Checking %s" % label, data={"key": key["id"]})
            try:
                item = check_one(key, keys, services, is_app)
            except Exception:
                item = key_error_record(key, is_app=is_app)
            out.append(item)
            # Publish only after this key's complete evidence is retained. Later
            # cancellation or a slow Firebase request cannot discard finished keys.
            job.result["saved"] = keep_results(request, entry, [item])
            job.result["counts"] = summarize_checks(out + resources)
            job.event("result", "%s: %s, danger %s/10 (%s)" % (
                label, item["status"], item["assessment"]["danger"],
                item["assessment"]["level"]),
                data={"key": key["id"], "status": item["status"],
                      "danger": item["assessment"]["danger"]})
            job.set_progress((number + 1) / max(1, total))
        if targets:
            job.event("step", "Checking %d Firebase resources without signing in (read only)"
                      % len(targets))
            for number, target in enumerate(targets):
                completed = firebase_run([target], read_content=read_content, page_limit=page_limit,
                                         object_limit=object_limit, check=job.check)
                for evidence in completed:
                    evidence = views.redact(evidence, secret)
                    record = resource_record(evidence)
                    firebase.append(evidence)
                    resources.append(record)
                    job.result["resources"] = list(resources)
                    job.result["firebase"] = list(firebase)
                    job.result["saved"] = keep_results(request, entry, [], [record])
                    job.result["counts"] = summarize_checks(out + resources)
                    job.event("result", "%s: %s (danger %s/10)" % (
                        record["resource"], evidence.get("outcome"),
                        record["assessment"]["danger"]),
                        data={"status": record["status"],
                              "danger": record["assessment"]["danger"]})
                job.set_progress((len(chosen) + number + 1) / max(1, total))
        saved = keep_results(request, entry, out, resources)
        return {"sid": entry.sid, "keys": out, "resources": views.redact(resources, secret),
                "firebase": views.redact(firebase, secret),
                "services": services, "saved": saved, "partial": False,
                "counts": summarize_checks(out + resources),
                "note": "Every result is a read-only check of exactly the operation shown, at "
                        "this time, from this network. Nothing was modified or deleted; a "
                        "denied request does not prove that a key or path is safe everywhere."}

    job = start_job(request, "keys", work)
    return {"job": job.id, "keys": [k["id"] for k in chosen], "firebase": len(targets)}


# ------------------------------------------------------------------ single checks
def _value(request: Request, data: Dict[str, Any], field: str) -> Dict[str, Any]:
    """The key to check: an inventory id of this scan, or a value the user typed."""
    entry = entry_of(request)
    key_id = data.get("key_id")
    if key_id is not None:
        if not isinstance(key_id, str):
            raise bad_request("key_id must be text")
        with entry.lock:
            key = views.key_by_id(entry.result, key_id)
        if key is None:
            raise not_found("No key %s in this scan" % key_id)
        if not key["value"]:
            raise bad_request("The scan kept only the masked value of %s. Rescan to test it."
                              % key_id)
        return {"id": key_id, "value": key["value"]}
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise bad_request("Give key_id or %s" % field)
    return {"id": None, "value": value.strip()}


@route("POST", "/api/scans/<sid>/keys/google", local=True)
def check_google(request: Request) -> Dict[str, Any]:
    data = request.json()
    authorized(data)
    key = _value(request, data, "key")
    if not views.GOOGLE_KEY.fullmatch(key["value"]):
        raise bad_request("Expected a complete Google API key")
    services = _services(data)
    evidence = google_key_check.check_google_services(key["value"], services)
    bound = evidence.get("key_sha256") == hashlib.sha256(key["value"].encode()).hexdigest()
    return normalize_check({"key_id": key["id"], "masked": mask_secret(key["value"]),
            "status": google_status(evidence), "summary": google_summary(evidence),
            "bound": bound, "result": views.redact(evidence, [key["value"]])})


@route("POST", "/api/scans/<sid>/keys/token", local=True)
def check_token(request: Request) -> Dict[str, Any]:
    data = request.json()
    authorized(data)
    key = _value(request, data, "token")
    provider = token_check.detect_provider(key["value"])
    if provider is None:
        raise bad_request("Not tested: this type needs a dedicated checker or more "
                          "information. Passwords, private keys and generic JWTs are not sent "
                          "to a guessed service.")
    evidence = token_check.check_token(key["value"], provider)
    bound = evidence.get("key_sha256") == hashlib.sha256(key["value"].encode()).hexdigest()
    name, endpoint = token_check.PROVIDERS[provider][0], token_check.PROVIDERS[provider][1]
    return normalize_check({"key_id": key["id"], "masked": mask_secret(key["value"]), "provider": provider,
            "service": name, "endpoint": endpoint,
            "status": TOKEN_STATUS.get(evidence.get("outcome"), "error"),
            "summary": token_summary(evidence), "bound": bound,
            "result": views.redact(evidence, [key["value"]])})


@route("POST", "/api/scans/<sid>/keys/firebase", local=True)
def check_firebase(request: Request) -> Dict[str, Any]:
    entry = entry_of(request)
    data = request.json()
    authorized(data)
    chosen = data.get("targets")
    if chosen is None:
        chosen = [data["target"]] if isinstance(data.get("target"), dict) else None
    with entry.lock:
        discovered = _firebase_targets(entry.result)
    if chosen is None:
        chosen = discovered[:MAX_FIREBASE_TARGETS]
    if not isinstance(chosen, list) or not chosen:
        raise bad_request("Give target (kind, target, path) or targets, or scan an app with "
                          "Firebase resources.")
    if len(chosen) > MAX_FIREBASE_TARGETS + 1:
        raise bad_request("At most %d resources per check" % (MAX_FIREBASE_TARGETS + 1))
    jobs = []
    for item in chosen:
        if isinstance(item, int) and 0 <= item < len(discovered):
            jobs.append(discovered[item])
            continue
        if not isinstance(item, dict) or item.get("kind") not in FIREBASE_KINDS \
                or not isinstance(item.get("target"), str) \
                or not isinstance(item.get("path", ""), str):
            raise bad_request("Each target needs kind (%s), target and path"
                              % ", ".join(FIREBASE_KINDS))
        known = next((d for d in discovered if d["kind"] == item["kind"]
                      and d["target"] == item["target"] and d["path"] == item.get("path", "")),
                     None)
        jobs.append(known or {"kind": item["kind"], "target": item["target"],
                              "path": item.get("path", ""), "source": "User supplied"})
    read_content = data.get("read_content", False)
    if not isinstance(read_content, bool):
        raise bad_request("read_content must be true or false")
    results = firebase_run(jobs, read_content=read_content,
                           page_limit=_budget(data, "page_limit", 1),
                           object_limit=_budget(data, "object_limit", 5))
    # keep each result (with its danger) on the scan, as the one-button job does
    records = [resource_record(evidence) for evidence in results
               if evidence.get("endpoint") or evidence.get("target")]
    saved = keep_results(request, entry, (), records)
    return {"results": results, "targets": jobs, "resources": records, "saved": saved,
            "counts": summarize_checks(records)}


@route("GET", "/api/key-check/services", local=True)
def key_services(request: Request) -> Dict[str, Any]:
    return {"google": [{"id": key, "name": value[0], "endpoint": value[1]}
                       for key, value in google_key_check.SERVICES.items()],
            "providers": [{"id": key, "name": value[0], "endpoint": value[1],
                           "method": value[2], "documentation": value[4]}
                          for key, value in token_check.PROVIDERS.items()],
            "firebase": list(FIREBASE_KINDS),
            "catalog": [{"id": p.id, "name": p.name, "category": p.category,
                         "live_testable": bool(p.check or p.delegate or p.id == "aws"),
                         "operations": ([{"name": value[0], "endpoint": value[1]}
                                          for value in google_key_check.SERVICES.values()]
                                         if p.delegate == "google" else
                                         [{"name": "Identity check", "endpoint": token_check.PROVIDERS[p.id][1]}]
                                         if p.delegate == "token" and p.id in token_check.PROVIDERS else
                                         [{"name": p.check.what, "endpoint": p.check.url}]
                                         if p.check else
                                         [{"name": "GetCallerIdentity (requires matching secret)",
                                           "endpoint": "https://sts.amazonaws.com/"}]
                                         if p.id == "aws" else []),
                         "docs": p.docs, "no_check": list(p.no_check)}
                        for p in keyrisk.PROVIDERS]}
