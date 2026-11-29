"""Original UI/export evidence must not change analysis, feedback or archive identities."""
import hashlib
import json
import re
import zlib
from html import escape

import pytest

from sca.decoded import DecodedFile
from sca.models import Finding, ScanResult
from sca.pipeline import Message, ScanOptions, run_scan
from sca.presentation import finding_text, view_result
from sca.report.html_report import api_tables, render_html
from sca.report.pdf_report import render_pdf
from sca.report.sarif import to_sarif
from sca.storage import Storage


def _pdf_text(pdf):
    streams = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        try:
            streams.append(zlib.decompress(match.group(1)))
        except zlib.error:
            streams.append(match.group(1))
    return b"\n".join(streams).decode("latin-1")


@pytest.fixture
def scanned():
    value = "fixture-" + "ab3F9x7Q_" * 160 + "-complete-value-tail"
    line = '  API_TOKEN = "%s"; marker = "<script>alert(17)</script>"' % value
    finding = Finding("SECRET-HARDCODED-001", "Hard-coded credential", "settings.py", 2,
                      cwe="CWE-798", snippet='API_TOKEN = "fixt***tail"',
                      context='   2 | API_TOKEN = "fixt***tail"',
                      language="python", engines=["secrets"], risk_score=7.5)
    raw_apis = {"values_visible": True, "summary": {"keys": 1, "endpoints": 1},
                "keys": [{"type": "Fixture token", "value": value, "severity": "high",
                          "locations": [{"file": finding.file, "line": 2}]}],
                "endpoints": [{"url": "https://api.example.test/data?token=" + value}]}
    original = ScanResult("fixture.apk", findings=[finding],
                          ai={"llm": "switched off"}, engines_used=["secrets"],
                          app={"kind": "apk", "apis": {"keys": [{"value": "fixt***tail"}]}},
                          decoded_files={finding.file: DecodedFile(
                              "python", "decoded", 3, ("# settings", line, "enabled = True"))},
                          visible_apis=raw_apis)
    return original, value, line


def test_original_export_keeps_complete_value_identity_and_escaped_html(scanned):
    original, value, line = scanned
    saved_before = json.dumps(original.to_dict(), sort_keys=True)
    view = view_result(original)
    finding = view.findings[0]
    assert finding.snippet == line
    assert finding.context == "   1 | # settings\n   2 | %s\n   3 | enabled = True" % line
    assert finding.fingerprint == original.findings[0].fingerprint
    exported = view.to_dict()
    assert exported["findings"][0]["fingerprint"] == original.findings[0].fingerprint
    assert value in json.dumps(exported)
    assert not {"decoded_files", "visible_apis", "credential_evidence"} & exported.keys()
    assert "_source_fingerprint" not in exported["findings"][0]
    assert not view.decoded_files and not view.visible_apis and view.credential_evidence is None
    sarif = to_sarif(view)["runs"][0]["results"][0]
    assert sarif["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] == line
    assert sarif["partialFingerprints"]["scaFingerprint/v1"] == original.findings[0].fingerprint
    html = render_html(view)
    assert escape(line) in html and value in html
    assert "<script>alert(17)</script>" not in html
    assert "Original values are shown" in html
    assert "Keys are masked" not in html and "passwords (masked)" not in html
    assert json.dumps(original.to_dict(), sort_keys=True) == saved_before


def test_presentation_copy_does_not_modify_model_inputs_or_saved_scan(scanned, tmp_path):
    original, value, _ = scanned
    before = original.to_dict()
    view = view_result(original)
    view.findings[0].engines.append("display-only")
    view.ai["llm"] = "display-only"
    view.app["apis"]["keys"][0]["value"] = "display-only"
    assert original.to_dict() == before
    assert original.visible_apis["keys"][0]["value"] == value
    storage = Storage(str(tmp_path / "history.sqlite"))
    restored = storage.load_scan(storage.save_scan(original))
    assert restored.findings[0].fingerprint == original.findings[0].fingerprint
    assert value not in json.dumps(restored.to_dict())
    assert restored.ai == {"llm": "switched off"}


def test_archived_or_out_of_snapshot_locations_keep_actual_stored_evidence(scanned):
    original, _, _ = scanned
    original.decoded_files.clear()
    original.visible_apis.clear()
    archived = view_result(original)
    assert finding_text(original, original.findings[0]) == original.findings[0].context
    # the report adds the danger of each key (sca/keyrisk.py); the stored evidence is kept
    for key in (archived.app.get("apis") or {}).get("keys") or []:
        assert key.get("danger") and key.get("live_test") == "not tested"
        for field in ("danger", "damage", "live_test"):
            key.pop(field, None)
    assert archived.to_dict() == original.to_dict()
    original.decoded_files["settings.py"] = DecodedFile("python", "decoded", 3, ("# only",))
    assert finding_text(original, original.findings[0], context=False) == original.findings[0].snippet


def test_fresh_pipeline_scan_exports_progress_messages(tmp_path):
    path = tmp_path / "settings.py"
    value = "fixture-only-F7r39xQa1KqZm-retired"
    path.write_text('API_SECRET = "%s"\n' % value, encoding="utf-8")
    result = run_scan(str(path), ScanOptions(
        save=False, use_feedback=False, use_ml=False, use_llm=False, use_semgrep=False,
        use_gitleaks=False, use_bandit=False, keep_decoded=True))
    assert result.steps and isinstance(result.steps[0], Message)
    original_step = result.steps[0]
    view = view_result(result)
    assert view.steps == [str(step) for step in result.steps]
    assert all(type(step) is str for step in view.steps)
    assert result.steps[0] is original_step
    assert original_step.kind and original_step.template
    assert value in json.dumps(view.to_dict())
    assert "kind" not in view.app and view.app.get("apis")
    html = render_html(view)
    assert value in html and "APIs and keys" in html
    assert "App package" not in html and "Mobile project" not in html
    assert "OWASP Mobile" not in html and "MASVS groups" not in html
    assert value in json.dumps(to_sarif(view))
    pdf = render_pdf(view)
    assert pdf.startswith(b"%PDF-")
    pdf_content = _pdf_text(pdf)
    assert "APIs and keys" in pdf_content
    assert "App facts" not in pdf_content and "OWASP Mobile" not in pdf_content


@pytest.mark.parametrize(("collection", "field", "title", "column"), [
    ("keys", "value", "Keys, tokens and passwords", 2),
    ("endpoints", "url", "Server addresses", 0),
    ("calls", "target", "API calls in the code", 1),
    ("paths", "path", "API paths", 0),
    ("config", "value", "Service identifiers", 1),
    ("env", "value", ".env entries", 3),
])
def test_original_inventory_table_keeps_entire_values(collection, field, title, column):
    value = "test-value-" + "u1Q4x9" * 150 + "-end"
    apis = {"values_visible": True, collection: [{field: value}]}
    rows = next(rows for name, _, rows in api_tables(apis) if name == title)
    assert rows[0][column] == value
    apis.pop("values_visible")
    masked_rows = api_tables(apis)[0][2]
    assert masked_rows[0][column] == value[:600] + "..."


def test_original_pdf_keeps_evidence_after_old_character_limits(scanned):
    original, _, _ = scanned
    pdf = render_pdf(view_result(original))
    content = _pdf_text(pdf)
    assert "complete-value-tail" in content
    assert "Original values are shown" in content
    assert "Keys are masked" not in content


def test_local_key_and_operation_tables_preserve_multiline_key_text():
    value = "-----BEGIN PRIVATE KEY-----\n" + "fixture-line-" * 80 + "\n-----END PRIVATE KEY-----\n"
    apis = {"values_visible": True, "keys": [{"value": value}], "check_probes": [{"key": value}]}
    tables = {name: rows for name, _, rows in api_tables(apis)}
    assert tables["Keys, tokens and passwords"][0][2] == value
    assert tables["Live check operations"][0][0] == value
    html = render_html(ScanResult("fixture.apk", app={"apis": apis}))
    assert html.count(escape(value)) == 2 and "white-space:pre-wrap" in html


def test_exports_keep_operation_counts_evidence_and_original_key(scanned):
    from sca import keyrisk

    original, value, _ = scanned
    item = original.visible_apis["keys"][0]
    original.key_checks = {keyrisk.key_ref(item): {
        "status": "public_only", "masked": "fixt***tail", "checked_at": "2026-11-29T10:00:00Z",
        "details": {"results": [
            {"service": "Firebase public configuration", "service_id": "firebase_config",
             "outcome": "accepted_from_scanner", "http_status": 200,
             "interpretation": "Public configuration only; no private data access."},
            {"service": "Gemini model catalog", "service_id": "gemini_models",
             "outcome": "request_denied", "http_status": 403,
             "reason": "API disabled <not a safety verdict>"},
        ]},
    }, "unavailable": {"status": "not_testable", "summary": "No read-only operation."}}
    before = json.dumps(original.to_dict(), sort_keys=True)

    view = view_result(original)
    apis = view.app["apis"]
    assert apis["check_summary"] == {
        "attempted": 2, "succeeded": 1, "denied": 1, "invalid": 0,
        "inconclusive": 0, "not_tested": 1,
    }
    assert apis["keys"][0]["value"] == value
    assert apis["keys"][0]["check"]["counts"]["attempted"] == 2
    assert apis["keys"][0]["check"]["value"] == value
    assert "masked" not in apis["keys"][0]["check"]
    assert [probe["key"] for probe in apis["check_probes"][:2]] == [value, value]
    assert "Firebase public configuration: succeeded (HTTP 200)" in apis["keys"][0]["live_test"]
    assert "Gemini model catalog: denied (HTTP 403)" in apis["keys"][0]["live_test"]
    rows = next(rows for name, _, rows in api_tables(apis) if name == "Live check operations")
    assert len(rows) == 3
    assert rows[0][0] == rows[1][0] == value
    assert "fixt***tail" not in json.dumps(view.to_dict())
    sarif_inventory = to_sarif(view)["runs"][0]["properties"]["apiInventory"]
    assert sarif_inventory["keys"][0]["value"] == value
    assert sarif_inventory["checkProbes"][0]["key"] == value
    html = render_html(view)
    assert "2 attempted, 1 succeeded" in html
    assert "API disabled &lt;not a safety verdict&gt;" in html
    assert "no address was contacted" not in html
    assert "2 attempted, 1 succeeded" in _pdf_text(render_pdf(view))
    assert json.dumps(original.to_dict(), sort_keys=True) == before
    apis["keys"][0]["check"]["details"]["results"][0]["interpretation"] = "presentation only"
    assert json.dumps(original.to_dict(), sort_keys=True) == before


def test_check_labels_use_exact_refs_and_never_reverse_a_shared_mask():
    from sca import keyrisk

    values = ["same-prefix-" + middle * 70 + "-same-suffix" for middle in ("A", "B")]
    keys = [{"type": "Fixture token", "value": value, "severity": "low",
             "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
             "locations": [{"file": "same.dart", "line": 7}]} for value in values]
    records = {keyrisk.key_ref(key): {"status": "invalid", "masked": "same-prefix-***-same-suffix",
                "details": {"service": "Provider %d" % i, "status": "invalid", "http_status": 401}}
               for i, key in enumerate(keys)}
    legacy = keyrisk.legacy_key_ref(keys[0])
    records[legacy] = {"status": "invalid", "masked": "same-prefix-***-same-suffix",
                       "details": {"service": "Ambiguous legacy check", "status": "invalid", "http_status": 401}}
    original = ScanResult("fixture.apk", app={"kind": "apk"}, key_checks=records,
                          visible_apis={"values_visible": True, "keys": keys})
    view = view_result(original)
    probes = view.app["apis"]["check_probes"]
    assert [p["key"] for p in probes] == values + [legacy]
    assert not view.key_checks[legacy]["value_available"] and "value" not in view.key_checks[legacy]
    assert [k["check"]["value"] for k in view.app["apis"]["keys"]] == values
    assert "same-prefix-***-same-suffix" not in json.dumps(view.to_dict())
    assert all(record["masked"] == "same-prefix-***-same-suffix" for record in original.key_checks.values())


@pytest.mark.parametrize("visibility", [None, False, True])
def test_dismissed_keys_are_included_only_in_explicit_local_full_value_reports(visibility):
    apis = {"keys": [
        {"type": "Retained fixture", "value": "retained-fixture-value", "severity": "low"},
        {"type": "Dismissed fixture", "value": "dismissed-fixture-value", "severity": "low", "dismissed": True},
    ]}
    if visibility is not None:
        apis["values_visible"] = visibility
    rows = api_tables(apis)[0][2]
    assert len(rows) == (2 if visibility is True else 1)
    result = ScanResult("fixture.apk", app={"apis": apis})
    for text in (render_html(result), _pdf_text(render_pdf(result))):
        assert "retained-fixture-value" in text
        assert ("dismissed-fixture-value" in text) is (visibility is True)
    if visibility is True:
        assert rows[1][3] == "low (dismissed)"


def test_local_exports_include_every_key_and_probe_after_the_old_sixty_row_cap():
    from sca import keyrisk

    values = ["fixture-key-%03d-full-value-tail" % number for number in range(65)]
    keys = [{"type": "Fixture token", "value": value, "severity": "low",
             "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
             "locations": [{"file": "keys.dart", "line": number + 1}],
             "dismissed": number == 64} for number, value in enumerate(values)]
    checks = {keyrisk.key_ref(key): {"status": "invalid", "masked": "hidden-***-value",
               "details": {"service": "probe-%03d" % number, "status": "invalid", "http_status": 401}}
              for number, key in enumerate(keys)}
    original = ScanResult("fixture.apk", app={"kind": "apk"}, key_checks=checks,
                          visible_apis={"values_visible": True, "keys": keys})
    view = view_result(original)
    html = render_html(view)
    pdf = _pdf_text(render_pdf(view))
    exported = json.dumps(view.to_dict())
    sarif = to_sarif(view)["runs"][0]["properties"]["apiInventory"]
    assert len(sarif["keys"]) == len(sarif["checkProbes"]) == 65
    assert "and 5 more" not in html and "and 5 more" not in pdf
    assert "hidden-***-value" not in html + pdf + exported + json.dumps(sarif)
    assert "dismissed" in html
    for value in values:
        assert html.count(value) == 2  # key row and its operation row, both complete
        assert value in pdf and value in exported
    assert "probe-064" in html and "probe-064" in pdf
