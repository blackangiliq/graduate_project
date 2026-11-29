"""Request accounting is derived from actual leaf evidence, including saved old scans."""
from sca.keychecks import normalize_check, summarize_checks


def test_google_operations_count_separately_and_unsupported_is_not_an_attempt():
    google = {"details": {"results": [
        {"service_id": "geocoding", "outcome": "request_denied", "http_status": 403},
        {"service_id": "gemini_models", "outcome": "authentication_rejected", "http_status": 400},
        {"service_id": "firebase_config", "outcome": "accepted_from_scanner", "http_status": 200},
        {"service_id": "elevation", "outcome": "inconclusive", "attempted": True},
    ]}}
    unsupported = {"status": "not_testable", "summary": "No provider known.", "details": {}}
    result = summarize_checks([google, unsupported])
    assert result == {"attempted": 4, "succeeded": 1, "denied": 1, "invalid": 1,
                      "inconclusive": 1, "not_tested": 1}
    assert normalize_check(google)["probes"][0]["operation"] == "geocoding"


def test_firebase_pages_and_content_count_leaf_requests_only():
    pages = {"kind": "firebase", "details": {"operation": "storage_list_pages", "results": [
        {"operation": "storage_list", "outcome": "anonymous_operation_allowed", "http_status": 200},
        {"operation": "storage_list", "outcome": "anonymous_operation_denied", "http_status": 403},
    ]}}
    empty_content = {"details": {"operation": "discovered_content_checks", "results": []}}
    assert summarize_checks([pages, empty_content])["attempted"] == 2
    assert len(normalize_check(pages)["probes"]) == 2


def test_old_unavailable_and_repeated_normalization_are_stable():
    old = {"details": {"outcome": "not_tested", "reason": "Target validation failed."}}
    first = normalize_check(old)
    assert first["counts"]["attempted"] == 0 and first["counts"]["not_tested"] == 1
    assert normalize_check(first) == first
    assert normalize_check(None) is None


def test_key_refs_separate_values_on_the_same_line_and_legacy_fallback_is_unambiguous():
    from sca import keyrisk
    first = {"rule_id": "SECRET-GOOGLE-001", "type": "Google API key", "service": "Google",
             "locations": [{"file": "config.js", "line": 1}], "value_sha256": "a" * 64}
    second = {**first, "value_sha256": "b" * 64}
    assert keyrisk.key_ref(first) != keyrisk.key_ref(second)
    assert keyrisk.key_ref(first) == keyrisk.key_ref({**first, "value": "masked***"})
    legacy = {keyrisk.legacy_key_ref(first): {"status": "invalid"}}
    assert keyrisk.lookup_check(first, legacy, [first])["status"] == "invalid"
    assert keyrisk.lookup_check(first, legacy, [first, second]) is None


def test_resource_recheck_replaces_old_pagination_reference():
    import threading
    from types import SimpleNamespace
    from sca import keyrisk
    from sca.web.api_keys import keep_results, resource_record
    endpoint = "https://firebasestorage.googleapis.com/v0/b/synthetic-bucket/o?maxResults=1&prefix="
    old = {"operation": "storage_list_pages", "endpoint": endpoint,
           "outcome": "anonymous_operation_denied", "results": [
               {"operation": "storage_list", "outcome": "anonymous_operation_denied", "http_status": 403}]}
    new = {**old, "resource_operation": "storage_list", "resource_endpoint": endpoint}
    result = SimpleNamespace(key_checks={keyrisk.resource_ref(old): {"details": old}}, scan_id=None)
    entry = SimpleNamespace(lock=threading.RLock(), result=result)
    request = SimpleNamespace(state=SimpleNamespace(hosted=False))
    record = resource_record(new)
    keep_results(request, entry, [], [record])
    assert len(result.key_checks) == 1
    assert keyrisk.resource_ref(old) not in result.key_checks
    assert summarize_checks(result.key_checks.values())["attempted"] == 1


def test_known_sdk_key_is_not_sent_for_live_validation(monkeypatch):
    from sca.engines import public_client_keys
    from sca.web.api_keys import check_one
    monkeypatch.setattr(public_client_keys, "identify_public_client_key", lambda value: {
        "library": "synthetic", "source": "https://example.invalid/sdk-constant"})
    key = {"id": "k1", "value": "synthetic-public-key", "item": {"type": "SDK client key", "public": True}}
    record = check_one(key, [key], ["geocoding"], True)
    assert record["counts"]["attempted"] == 0 and record["counts"]["not_tested"] == 1
    assert "SDK initialization" in record["summary"]


def test_resource_not_found_is_unknown_and_listing_is_not_critical_content_access():
    from sca.keyrisk import assess_resource
    unknown = assess_resource({"operation": "storage_list", "outcome": "not_found_or_unavailable"})
    assert unknown["authenticated"] is None
    assert "requires authentication" not in unknown["impact"][0]
    listing = assess_resource({"operation": "storage_list", "outcome": "anonymous_operation_allowed"})
    assert listing["level"] == "medium" and listing["authenticated"] is False
    assert "does not demonstrate" in listing["impact"][0]


def test_google_public_config_only_is_not_full_secret_validation():
    from sca.web.api_keys import google_status
    assert google_status({"results": [{"service_id": "firebase_config", "outcome": "accepted_from_scanner"}]}) == "public_only"
    assert google_status({"results": [{"service_id": "gemini_models", "outcome": "authentication_rejected",
                                        "http_status": 400}]}) == "invalid"


def test_bounded_firebase_empty_and_metadata_do_not_claim_private_data():
    from sca.keyrisk import assess_resource
    base = {"operation": "rtdb", "outcome": "anonymous_operation_allowed", "records_returned": 0}
    empty = assess_resource({**base, "has_data": False})
    metadata = assess_resource({**base, "has_data": True, "content_read": False, "child_keys_returned": 3})
    contents = assess_resource({**base, "has_data": True, "content_read": True, "records_returned": 2})
    assert empty["danger"] == 1 and not empty["damage_kinds"]
    assert metadata["danger"] == 2 and not metadata["damage_kinds"]
    assert contents["danger"] == 5 and "intended audience" in contents["impact"][0]


def test_google_library_hints_cannot_override_jwt_or_private_key_format():
    from sca import keyrisk
    assert keyrisk.identify("eyJsynthetic.payload.signature", ["Google HTTP Client"]) is None
    assert keyrisk.identify("-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----", ["Google HTTP Client"]) is None
    assert keyrisk.identify("AIza-incomplete", ["Google API key"]) is None


def test_malformed_google_candidate_is_not_sent_or_allowed_to_abort(monkeypatch):
    from sca.web import api_keys
    monkeypatch.setattr(api_keys, "test_key", lambda *a: (_ for _ in ()).throw(AssertionError("No network test expected")))
    key = {"id": "k1", "value": "AIza-incomplete", "item": {"type": "Google API key", "service": "Google"}}
    result = api_keys.check_one(key, [key], list(api_keys.google_key_check.SERVICES), True)
    assert result["status"] == "not_testable" and result["counts"]["attempted"] == 0
    assert "complete Google API key format" in result["summary"]


def test_exact_sdk_fixture_has_neutral_risk_and_never_reaches_google(monkeypatch):
    import hashlib
    from sca import keyrisk
    from sca.engines import public_fixtures
    from sca.web import api_keys
    value = "eyJsynthetic.payload.signature"
    digest = hashlib.sha256(value.encode()).hexdigest()
    monkeypatch.setitem(public_fixtures.PUBLIC_FIXTURES, (public_fixtures.JWT_KIND, digest),
        {"library": "Google HTTP Client", "symbol": "SyntheticTest.JWT", "source": "https://example.invalid/fixture", "commit": "synthetic"})
    monkeypatch.setattr(api_keys, "test_key", lambda *a: (_ for _ in ()).throw(AssertionError("Fixture must not be checked externally")))
    key = {"id": "k3", "value": value, "item": {"type": "Known public SDK test JWT", "service": "Google HTTP Client",
            "public": True, "advice": "public_fixture", "provenance": public_fixtures.identify_public_fixture(value)}}
    result = api_keys.check_one(key, [key], list(api_keys.google_key_check.SERVICES), True)
    assert result["status"] == "not_testable" and result["counts"]["attempted"] == 0
    assert "SDK test fixture" in result["summary"]
    assessment = result["assessment"]
    assert assessment["public_fixture"] and assessment["danger"] == 1 and not assessment["damage"]
    assert not assessment["testable"] and assessment["provider"] != "google"
    assert keyrisk.assess(key["item"])["public_fixture"]  # masked archive provenance registry
