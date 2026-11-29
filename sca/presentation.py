"""Original evidence for the dashboard and its exports, separate from analysis data.

The pipeline's findings keep their existing identity and model inputs. A fresh scan's
source snapshots provide the literal evidence for display. Legacy archived scans
without those snapshots need rescanning to recover their original values.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import fields

from .models import Finding, ScanResult
from .sourceview import marked_window


def finding_focus(result: ScanResult, finding: Finding) -> str:
    # Exact detector coordinates take precedence over other keys on the same line.
    if getattr(finding, "column", 0) > 0:
        return ""
    for key in (getattr(result, "visible_apis", None) or {}).get("keys", ()):
        if any(location.get("file") == finding.file and location.get("line") == finding.line
               for location in key.get("locations", ())):
            if key.get("rule_id") in finding.rule_ids or key.get("rule_id") == finding.rule_id:
                return str(key.get("value") or "")
    return ""


def finding_text(result: ScanResult, finding: Finding, *, context: bool = True) -> str:
    """Read the exact scanned line or its surrounding lines, with stored-text fallback."""
    file = result.decoded_files.get(finding.file)
    if file is None or not 1 <= finding.line <= len(file.lines):
        return (finding.context or finding.snippet) if context else finding.snippet
    def displayed(number):
        return marked_window(file.lines[number - 1],
                             column=getattr(finding, "column", 0) if number == finding.line else 0,
                             end_column=getattr(finding, "end_column", 0) if number == finding.line else 0,
                             focus=finding_focus(result, finding) if number == finding.line else "")
    if not context:
        return displayed(finding.line)
    first, last = max(1, finding.line - 3), min(len(file.lines), finding.line + 3)
    return "\n".join("%4d | %s" % (number, displayed(number))
                     for number in range(first, last + 1))


class _PresentationFinding(Finding):
    """A report copy whose identity still names the original analyzed finding."""

    def __init__(self, original: Finding, snippet: str, context: str) -> None:
        super().__init__(**{field.name: deepcopy(getattr(original, field.name, field.default))
                            for field in fields(Finding) if field.init})
        # Not a dataclass field: asdict/to_dict must not serialize this implementation detail.
        self._source_fingerprint = original.fingerprint
        self.snippet, self.context = snippet, context

    @property
    def fingerprint(self) -> str:
        return self._source_fingerprint


def view_result(result: ScanResult) -> ScanResult:
    """Create an independent export view with available original evidence and API values.

    Never pass this presentation copy to model review or history storage. The original
    result remains unchanged, including its fingerprints and previously masked reports.
    Source snapshots themselves are not included in the exported result.
    """
    session_fields = {"decoded_files", "credential_evidence", "visible_apis", "findings", "steps"}
    view = ScanResult(**{field.name: deepcopy(getattr(result, field.name))
                         for field in fields(ScanResult) if field.name not in session_fields})
    # Progress Message is an immutable str subclass with a multi-argument constructor;
    # deepcopy cannot recreate it. Reports need its rendered text, not translation metadata.
    view.steps = [str(step) for step in result.steps]
    view.findings = [_PresentationFinding(finding,
                                          finding_text(result, finding, context=False),
                                          finding_text(result, finding))
                     for finding in result.findings]
    visible_apis = getattr(result, "visible_apis", None)
    if visible_apis:
        view.app["apis"] = deepcopy(visible_apis)
    _key_danger(view, result)
    view._original_text_visible = bool(result.decoded_files)
    return view


def _key_danger(view: ScanResult, result: ScanResult) -> None:
    """Write the danger of every key and the result of its live test (kept with the scan)
    into the inventory of the report copy, so that reports show them next to each key."""
    from . import keychecks, keyrisk
    from .flutter.context import APP_KINDS
    apis = (view.app or {}).get("apis")
    if not isinstance(apis, dict):
        return
    is_app = (view.app or {}).get("kind") in APP_KINDS or bool(apis.get("is_app"))
    checks = result.key_checks if isinstance(result.key_checks, dict) else {}
    # Resolve retained checks by identity, never by reversing a masked prefix/suffix.
    # A legacy same-location ref may name several keys; leave that label unresolved.
    values_by_ref = {}
    if apis.get("values_visible"):
        for item in apis.get("keys") or []:
            if not isinstance(item, dict) or not isinstance(item.get("value"), str) or not item["value"]:
                continue
            for ref in (keyrisk.key_ref(item), keyrisk.legacy_key_ref(item)):
                values_by_ref.setdefault(ref, set()).add(item["value"])
    full_values = {ref: next(iter(values)) for ref, values in values_by_ref.items() if len(values) == 1}
    display_checks = {}
    for ref, record in checks.items():
        check = keychecks.normalize_check(deepcopy(record))
        if not check:
            continue
        if apis.get("values_visible"):
            check.pop("masked", None)
            check["value_available"] = ref in full_values
            if ref in full_values:
                check["value"] = full_values[ref]
        display_checks[ref] = check
    view.key_checks = deepcopy(display_checks)
    for item in apis.get("keys") or []:
        if not isinstance(item, dict):
            continue
        check = keyrisk.lookup_check(item, display_checks, apis.get("keys") or [])
        if check and apis.get("values_visible") and not check.get("value_available"):
            check = None
        assessment = keyrisk.assess(item, check, is_app=is_app,
                                    value=str(item.get("value") or ""))
        item["danger"] = "%.1f/10 %s" % (assessment["danger"], assessment["level"])
        item["damage"] = "; ".join(d[0].split(":")[0] for d in assessment["damage"])
        item["live_test"] = ("%s (%s)" % (check.get("status"), check.get("checked_at", ""))
                             if check else "not tested")
        if check:
            item["check"] = check
            operations = ["%s: %s%s" % (probe.get("service") or probe.get("operation") or "Operation",
                            probe.get("outcome") or "inconclusive",
                            " (HTTP %s)" % probe["http_status"] if probe.get("http_status") is not None else "")
                          for probe in check.get("probes", [])]
            if operations:
                item["live_test"] += "; " + "; ".join(operations)
    if checks:
        apis["check_summary"] = keychecks.summarize_checks(checks.values())
        apis["check_probes"] = [
            {**probe, "key": str(full_values.get(ref) or record.get("endpoint") or ref),
             "checked_at": str(record.get("checked_at") or "")}
            for ref, record in display_checks.items()
            for probe in record.get("probes", [])
        ]
