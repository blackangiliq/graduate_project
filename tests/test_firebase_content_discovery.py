"""Bounded, anonymous Firebase discovery/content evidence; all responses are synthetic."""
import io
import json
from email.message import Message
from urllib.parse import parse_qs, urlsplit

import pytest

from sca import firebase_check as firebase


def test_discovery_reads_call_target_and_retains_source_location():
    targets = firebase.discover_targets({"calls": [{
        "target": "https://firestore.googleapis.com/v1/projects/fixture-project/databases/(default)/documents/settings/app",
        "method": "GET", "file": "lib/config.dart", "line": 17,
    }]})
    assert len(targets) == 1
    assert targets[0]["kind"] == "firestore"
    assert targets[0]["path"] == "settings/app"
    assert targets[0]["source"] == "lib/config.dart:17"


class Response(io.BytesIO):
    def __init__(self, body, status=200, content_type="application/json"):
        super().__init__(body if isinstance(body, bytes) else json.dumps(body).encode())
        self.code = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type


def fake_opener(monkeypatch, *responses):
    queue, requests = iter(responses), []
    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            assert request.get_method() == "GET"
            assert not request.has_header("Authorization")
            assert "auth" not in parse_qs(urlsplit(request.full_url).query)
            result = next(queue)
            if isinstance(result, Exception):
                raise result
            return result
    monkeypatch.setattr(firebase, "build_opener", lambda redirect: Opener())
    return requests


@pytest.mark.parametrize("body,count", [(None, 0), ({}, 0), ([], 0),
                                      ({"a": {"version": 2}, "b": {"version": 3}}, 2),
                                      ([None, {"lang": "ar"}, None], 1), (False, 1), (0, 1)])
def test_rtdb_content_counts_actual_returned_children_or_scalar(monkeypatch, body, count):
    requests = fake_opener(monkeypatch, Response(body))
    result = firebase.check_firebase("rtdb", "https://owned.firebaseio.com", "config",
                                     read_content=True, row_limit=10)
    query = parse_qs(urlsplit(requests[0].full_url).query)
    assert query == {"orderBy": ['"$key"'], "limitToFirst": ["10"]}
    assert result["outcome"] == "anonymous_operation_allowed"
    assert result["records_returned"] == count
    assert result["has_data"] is bool(count) and result["content_read"] is bool(count)
    assert "total" in result["count_scope"]
    if not count:
        assert "zero existing records" in result["interpretation"]


def test_default_rtdb_probe_remains_shallow_without_record_contents(monkeypatch):
    requests = fake_opener(monkeypatch, Response({"config": True, "settings": True}))
    result = firebase.check_firebase("rtdb", "https://owned.firebaseio.com")
    assert parse_qs(urlsplit(requests[0].full_url).query) == {"shallow": ["true"]}
    assert result["records_returned"] == 0 and result["child_keys_returned"] == 2
    assert result["has_data"] and not result["content_read"]


@pytest.mark.parametrize("body,status,ctype,outcome", [
    ({"error": "Permission denied"}, 403, "application/json", "anonymous_operation_denied"),
    (b"<html>Proxy rejected</html>", 403, "text/html", "anonymous_operation_denied"),
    ({"error": {"message": "denied"}}, 200, "application/json", "inconclusive"),
    ({"error": None}, 200, "application/json", "inconclusive"),
    (b"<html>Sign in</html>", 200, "text/html", "inconclusive"),
    (b"null", 200, "text/html", "inconclusive"),
    (b"NaN", 200, "application/json", "inconclusive"),
    ({}, 404, "application/json", "not_found_or_unavailable"),
])
def test_denials_unexpected_html_and_json_errors_never_prove_content(monkeypatch, body, status, ctype, outcome):
    fake_opener(monkeypatch, Response(body, status, ctype))
    result = firebase.check_firebase("rtdb", "https://owned.firebaseio.com", read_content=True)
    assert result["outcome"] == outcome and result["records_returned"] is None
    assert not result["content_read"]


def test_byte_truncation_does_not_invent_record_counts(monkeypatch):
    fake_opener(monkeypatch, Response({"a": "x" * 1000}))
    result = firebase.check_firebase("rtdb", "https://owned.firebaseio.com", read_content=True, byte_limit=256)
    assert result["outcome"] == "inconclusive" and result["records_returned"] is None
    assert result["response_truncated"] and result["limit_reached"]
    assert len(result["response_body"].encode()) <= 256 and result["bytes_received"] == 257


def doc(number):
    return {"name": "projects/owned-project/databases/(default)/documents/config/" + str(number),
            "fields": {"version": {"integerValue": str(number)}}}


def test_firestore_pages_share_a_total_row_budget_and_only_returned_rows_count(monkeypatch):
    requests = fake_opener(monkeypatch, Response({"documents": [doc(1)], "nextPageToken": "next/opaque"}),
                           Response({"documents": [doc(2), doc(3)], "nextPageToken": "still-more"}))
    result = firebase.check_firebase("firestore_collection", "owned-project", "config",
                                     read_content=True, row_limit=3, page_limit=3)
    assert len(requests) == 2 and result["pages_checked"] == 2
    assert parse_qs(urlsplit(requests[0].full_url).query) == {"pageSize": ["3"]}
    assert parse_qs(urlsplit(requests[1].full_url).query) == {"pageSize": ["2"], "pageToken": ["next/opaque"]}
    assert result["records_returned"] == 3 and len(result["items"]) == 3
    assert result["limit_reached"] and result["next_page_available"]
    assert result["next_page_token"] == "still-more"
    assert result["bytes_received"] == sum(page["bytes_received"] for page in result["results"])
    assert result["bytes_received"] > result["results"][0]["bytes_received"]
    assert not result["partial_failure"]


@pytest.mark.parametrize("payload", [{}, {"documents": []}])
def test_empty_firestore_collection_does_not_prove_guessed_path_exists(monkeypatch, payload):
    fake_opener(monkeypatch, Response(payload))
    result = firebase.check_firebase("firestore_collection", "owned-project", "settings", read_content=True)
    assert result["records_returned"] == 0 and not result["has_data"]
    assert "not proven to exist" in result["interpretation"]


def test_firestore_bad_document_shape_is_inconclusive(monkeypatch):
    fake_opener(monkeypatch, Response({"documents": ["not-a-document"]}))
    result = firebase.check_firebase("firestore_collection", "owned-project", "settings", read_content=True)
    assert result["outcome"] == "inconclusive" and result["records_returned"] is None
    assert "interpretation" not in result


def test_page_failure_preserves_successful_page_and_reports_partial_evidence(monkeypatch):
    fake_opener(monkeypatch, Response({"documents": [doc(1)], "nextPageToken": "next"}), OSError("offline"))
    result = firebase.check_firebase("firestore_collection", "owned-project", "settings", read_content=True, page_limit=3)
    assert result["records_returned"] == 1 and result["partial_failure"]
    assert result["results"][1]["outcome"] == "inconclusive"


def test_discovery_does_not_invent_projects_and_keeps_guesses_labeled():
    apis = {"firebase": {"database_urls": ["https://observed.firebaseio.com"], "project_id": "owned-project"},
            "endpoints": [{"url": "https://observed.firebaseio.com/notifications.json?auth=secret"}]}
    original = firebase.discover_targets(apis)
    assert len(original) == 2 and not any(t["candidate"] for t in original)
    assert original[1]["endpoint"].endswith("/notifications.json?shallow=true")
    candidates = firebase.discover_targets(apis, enumerate_paths=True, candidate_limit=8)
    assert len(candidates) == 8 and candidates[:2] == original
    assert all(t["target"] == "owned-project" for t in candidates if t["kind"] == "firestore_collection")
    assert all(t["provenance"] == "wordlist" and t["existence"] == "unknown_until_read" for t in candidates[2:])
    assert "secret" not in json.dumps(candidates)
    no_project = firebase.discover_targets({"firebase": {"database_urls": ["https://guess-project.firebaseio.com"]}}, enumerate_paths=True)
    assert not any(t["kind"].startswith("firestore") for t in no_project)


def test_only_explicit_firebase_paths_attach_to_observed_project():
    apis = {"firebase": {"project_id": "owned-project"}, "paths": [
        {"path": "settings", "service": "Firestore"},
        {"path": "settings/current", "service": "Cloud Firestore"},
        {"path": "/api/users"},
    ]}
    found = firebase.discover_targets(apis)
    assert [(x["kind"], x["path"]) for x in found] == [("firestore_collection", "settings"), ("firestore", "settings/current")]
    assert not any(x["candidate"] for x in found)


def test_optional_discovery_coverage_lists_every_budget_exclusion():
    coverage = {}
    apis = {"firebase": {"database_urls": ["https://owned.firebaseio.com"], "project_id": "owned-project"}}
    found = firebase.discover_targets(apis, enumerate_paths=True, candidate_limit=3, coverage=coverage)
    assert len(found) == coverage["retained"] == 3
    assert coverage["total"] == 1 + 2 * len(firebase.COMMON_PUBLIC_PATHS)
    assert coverage["excluded_count"] == coverage["total"] - 3
    assert coverage["truncated"]
    assert all(item["budget_excluded"] and item["skip_reason"] for item in coverage["excluded"])
    assert len({item["endpoint"] for item in found + coverage["excluded"]}) == coverage["total"]


@pytest.mark.parametrize("kwargs", [{"row_limit": 0}, {"row_limit": True}, {"row_limit": 101},
                                    {"byte_limit": 0}, {"byte_limit": 262145}, {"page_limit": 4},
                                    {"read_content": "yes"}])
def test_invalid_budgets_rejected_before_network(kwargs):
    with pytest.raises(ValueError):
        firebase.check_firebase("rtdb", "https://owned.firebaseio.com", **kwargs)
