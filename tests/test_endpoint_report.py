"""Untrusted API responses must remain inert in the local HTML export."""
import json

from sca.models import ScanResult
from sca.presentation import view_result
from sca.report.html_report import render_html


def test_endpoint_response_is_escaped_and_keeps_bounded_count():
    scan = ScanResult(target="fixture-app")
    scan.endpoint_checks = {"one": {
        "id": "one", "url": "https://fixture.invalid/config?a=<script>",
        "method": "GET", "status": "reachable_json", "attempted": True,
        "http_status": 200, "record_count": 2, "bytes_read": 128,
        "truncated": True, "provenance": "wordlist", "source": "common config path",
        "risk": {"level": "medium", "score": 6.0, "reason": "Review sensitivity"},
        "response_text": '{"value":"</pre><script>alert(1)</script>"}',
    }}
    before = json.dumps(scan.endpoint_checks, sort_keys=True)
    report = render_html(scan)
    assert "Anonymous API and Firebase read checks" in report
    assert "</pre><script>alert(1)</script>" not in report
    assert "&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert '<th>Returned records</th><td style="overflow-wrap:anywhere">2</td>' in report
    assert '<th>Response truncated</th><td style="overflow-wrap:anywhere">yes</td>' in report
    assert "6.0/10 medium" in report
    assert json.dumps(scan.endpoint_checks, sort_keys=True) == before
    exported = view_result(scan)
    assert exported.to_dict()["endpoint_checks"] == scan.endpoint_checks
    exported.endpoint_checks["one"]["response_text"] = "changed export copy"
    assert json.dumps(scan.endpoint_checks, sort_keys=True) == before


def test_untested_endpoint_does_not_claim_zero_returned_records():
    scan = ScanResult(target="fixture-app")
    scan.endpoint_checks = {"skip": {
        "url": "https://fixture.invalid/logout", "status": "skipped", "attempted": False,
        "record_count": None, "reason": "Action path excluded from read checks",
    }}
    report = render_html(scan)
    assert "not established" in report
    assert "No response body was retained." in report
    assert '<th>Request sent</th><td style="overflow-wrap:anywhere">no</td>' in report


def test_no_endpoint_results_does_not_invent_live_report_section():
    assert "Anonymous API and Firebase read checks" not in render_html(ScanResult(target="fixture"))
