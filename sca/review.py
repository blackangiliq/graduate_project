"""The reviewer's decision on one finding, shared by the web interface and the AI auditor.

    review(result, index, verdict, storage)   verdict: "tp" | "fp" | "clear"

The decision is stored (so that later scans of the project apply it again), applied to the
finding now, and the project score, the tier of the finding and the key inventory are
brought up to date.
"""
from __future__ import annotations

from typing import Any

from . import scoring
from .models import Finding, ScanResult

VERDICTS = ("tp", "fp", "clear")


def review(result: ScanResult, index: int, verdict: str, storage: Any) -> Finding:
    if verdict not in VERDICTS:
        raise ValueError("verdict must be one of %s" % ", ".join(VERDICTS))
    if not 0 <= index < len(result.findings):
        raise IndexError("no finding %d" % index)
    finding = result.findings[index]
    if verdict == "clear":
        storage.clear_feedback(finding.fingerprint)
        finding.user_verdict = ""
        if finding.status == "dismissed":
            finding.status = "open"
    elif verdict == "fp":
        storage.set_feedback(finding, "fp")
        finding.user_verdict, finding.status = "false_positive", "dismissed"
    else:
        storage.set_feedback(finding, "tp")
        finding.user_verdict, finding.status = "true_positive", "open"
        finding.confidence = max(finding.confidence, 0.97)
    scoring.assign_tier(finding)
    finding.risk_score = scoring.risk_score(finding)
    result.score, result.grade = scoring.project_score(result.findings, result.lines_scanned)
    from .flutter.inventory import refresh_keys
    for apis in ((getattr(result, "app", None) or {}).get("apis"),
                 getattr(result, "visible_apis", None)):
        if isinstance(apis, dict):  # a dismissed key leaves the inventory, a confirmed returns
            refresh_keys(apis, result.findings)
    return finding
