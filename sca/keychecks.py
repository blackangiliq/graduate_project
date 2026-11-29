"""Display/persistence shape for live checks, including older saved evidence.

One probe is one attempted HTTP operation, not one key or a pagination wrapper.
No network operations or credential values are created by this module.
"""
import json
from collections.abc import Mapping

OUTCOMES = ("succeeded", "denied", "invalid", "inconclusive", "not_tested")
_OUTCOMES = {
    "accepted_from_scanner": "succeeded", "authentication_accepted": "succeeded",
    "anonymous_operation_allowed": "succeeded", "anonymous_content_read_confirmed": "succeeded",
    "request_denied": "denied", "operation_denied": "denied",
    "anonymous_operation_denied": "denied", "anonymous_content_read_denied": "denied",
    "authentication_rejected": "invalid", "not_tested": "not_tested",
}


def counts(probes):
    result = {"attempted": 0, **{name: 0 for name in OUTCOMES}}
    for probe in probes:
        outcome = probe.get("outcome", "inconclusive")
        attempted = bool(probe.get("attempted"))
        if not attempted:
            outcome = "not_tested"
        elif outcome not in OUTCOMES or outcome == "not_tested":
            outcome = "inconclusive"
        result["attempted"] += int(attempted)
        result[outcome] += 1
    return result


def _leaves(evidence):
    nested = evidence.get("results")
    if isinstance(nested, list):
        for child in nested:
            if isinstance(child, Mapping):
                yield from _leaves(child)
    else:
        yield evidence


def normalize_check(record):
    """Copy a kept result with normalized probes/counts, deriving legacy evidence too."""
    if not isinstance(record, Mapping):
        return None
    result = dict(record)
    probes = []
    details = record.get("details") or record.get("result") or {}
    existing = record.get("probes")
    if isinstance(existing, list):
        probes = [dict(probe) for probe in existing if isinstance(probe, Mapping)]
    elif isinstance(details, Mapping) and details:
        for evidence in _leaves(details):
            raw_outcome = str(evidence.get("outcome") or "")
            outcome = _OUTCOMES.get(raw_outcome)
            if outcome is None:
                outcome = {"valid": "succeeded", "public_only": "succeeded", "restricted": "denied", "invalid": "invalid",
                           "not_testable": "not_tested", "skipped": "not_tested"}.get(
                               str(evidence.get("status") or ""), "inconclusive")
            if evidence.get("denial_reason") == "invalid_key" or raw_outcome == "request_denied" and any(
                    part in str(evidence.get("reason") or "").lower() for part in
                    ("api key not valid", "invalid api key", "api key is invalid")):
                outcome = "invalid"
            # Legacy evidence predates `attempted`. Its actual response/outcome is enough,
            # but a validation failure explicitly marked not_tested is not a request.
            attempted = bool(evidence.get("attempted", outcome != "not_tested"))
            probe = {
                "service": str(evidence.get("service") or record.get("provider_name") or record.get("service") or ""),
                "operation": str(evidence.get("service_id") or evidence.get("operation") or evidence.get("service") or "Identity check"),
                "endpoint": str(evidence.get("endpoint") or ""),
                "outcome": outcome, "attempted": attempted,
            }
            for field in ("http_status", "reason", "interpretation", "denial_reason", "evidence_scope", "documentation"):
                if evidence.get(field) is not None:
                    value = evidence[field]
                    probe[field] = value if field == "http_status" or isinstance(value, str) else \
                        json.dumps(value, ensure_ascii=False)
            probes.append(probe)
    else:
        probes.append({"service": str(record.get("provider_name") or record.get("service") or ""),
                       "operation": "Live verification", "endpoint": "", "outcome": "not_tested",
                       "attempted": False, "reason": str(record.get("summary") or "No request evidence retained.")})
    result["probes"] = probes
    result["counts"] = counts(probes)
    return result


def summarize_checks(records):
    """Counts for the latest retained result of each key/resource, not a lifetime total."""
    probes = []
    for record in records:
        normalized = normalize_check(record)
        if normalized:
            probes.extend(normalized["probes"])
    return counts(probes)
