import io
from unittest.mock import patch
import pytest
from sca.google_key_check import check_google_key, check_google_services

class Response(io.BytesIO):
    code = 200

@pytest.mark.parametrize("service,body,outcome", [
    ("geocoding", b'{"status":"OK","results":[]}', "accepted_from_scanner"),
    ("geocoding", b'{"status":"REQUEST_DENIED","error_message":"billing"}', "request_denied"),
    ("timezone", b'{"status":"REQUEST_DENIED","errorMessage":"disabled"}', "request_denied"),
    ("youtube", b'{}', "inconclusive"),
    ("gemini_models", b'{"models":[]}', "accepted_from_scanner"),
    ("firebase_config", b'{"projectId":"test"}', "accepted_from_scanner"),
    ("elevation", b'{"status":"OK","results":[]}', "accepted_from_scanner"),
    ("translation_languages", b'{"data":{"languages":[]}}', "accepted_from_scanner"),
    ("translation_languages", b'{"data":{}}', "inconclusive"),
    ("youtube", b'[]', "inconclusive"),
    ("youtube", b'not json', "inconclusive"),
])
def test_evidence_classification(service, body, outcome):
    with patch("sca.google_key_check.build_opener") as opener:
        opener.return_value.open.return_value = Response(body)
        result = check_google_key("AIza" + "a" * 35, service)
    assert result["outcome"] == outcome
    assert "AIza" not in str(result)
    if service == "timezone":
        assert result["reason"] == "disabled"
    if service == "firebase_config":
        assert "not proof" in result["interpretation"]

def test_unknown_services_never_make_requests():
    with patch("sca.google_key_check.build_opener") as opener:
        with pytest.raises(ValueError):
            check_google_services("AIza" + "a" * 35, ["unknown"])
        opener.assert_not_called()


def test_google_invalid_key_http_400_and_reason_are_preserved():
    response = Response(b'{"error":{"message":"API key not valid.","status":"INVALID_ARGUMENT"}}')
    response.code = 400
    with patch("sca.google_key_check.build_opener") as opener:
        opener.return_value.open.return_value = response
        result = check_google_key("AIza" + "a" * 35, "gemini_models")
    assert result["outcome"] == "authentication_rejected"
    assert result["denial_reason"] == "invalid_key" and result["attempted"] is True


def test_network_failure_counts_as_attempted_not_success():
    with patch("sca.google_key_check.build_opener") as opener:
        opener.return_value.open.side_effect = OSError("synthetic offline")
        result = check_google_key("AIza" + "a" * 35)
    assert result["attempted"] is True and result["outcome"] == "inconclusive"
