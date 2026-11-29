"""Exact SDK attribution survives Base64 recovery without hiding neighboring credentials."""
import base64
import hashlib
from pathlib import Path

import pytest

from sca import encoded
from sca.engines import public_client_keys, secrets
from sca.flutter import checks, inventory
from sca.walker import SourceFile


def synthetic(seed):
    return "AIza" + hashlib.sha256(seed.encode()).hexdigest()[:35]


def register(monkeypatch, value):
    digest = hashlib.sha256(value.encode()).hexdigest()
    item = {"library": "Example SDK", "symbol": "Client.DEFAULT_KEY", "commit": "1" * 40,
            "source": "https://example.invalid/source/" + "1" * 40 + "/Client.java"}
    monkeypatch.setitem(public_client_keys.PUBLIC_CLIENT_KEYS, digest, item)
    return digest


def test_known_digest_has_immutable_source_without_a_key_literal():
    digest = "943e04b6f840979797c979a5987dceda1d46d5df174d4d5b18c2a61fb2f4bd87"
    item = public_client_keys.key_for_digest(digest)
    assert item["library"] == "OneSignal"
    assert item["symbol"] == "PushRegistratorFCM.FCM_DEFAULT_API_KEY_BASE64"
    assert len(item["commit"]) == 40 and "/" + item["commit"] + "/" in item["source"]
    assert item["reference"].endswith("/issues/2257")
    assert public_client_keys.key_for_digest("0" * 64) is None


@pytest.mark.parametrize("base64_encoded", [False, True])
def test_exact_public_client_key_is_visible_with_provenance_and_unknown_stays_high(monkeypatch, base64_encoded):
    known, unknown = synthetic("known"), synthetic("unknown")
    digest = register(monkeypatch, known)
    text = known + "\n" + unknown
    sf = SourceFile(Path("classes.dex"), "classes.dex", "config", text, origin="strings")
    if base64_encoded:
        sf = SourceFile(Path("classes.dex"), "classes.dex", "config",
                        base64.b64encode(known.encode()).decode() + "\n" + unknown, origin="strings")
        recovered, _ = encoded.recover([sf])
        files = [sf] + recovered
    else:
        files = [sf]
    findings = secrets.scan(files)
    assert sorted(f.severity for f in findings) == ["high", "info"]
    shown = inventory.build(None, files, findings, reveal_values=True)
    keys = {k["value"]: k for k in shown["keys"]}
    assert set(keys) == {known, unknown}
    assert keys[known]["public"] and keys[known]["severity"] == "info"
    assert keys[known]["service"] == "Google" and keys[known]["advice"] == "public_sdk"
    assert keys[known]["provenance"]["sha256"] == digest
    assert not keys[unknown]["public"] and keys[unknown]["severity"] == "high"
    assert shown["summary"]["keys"] == 2 and shown["summary"]["secret_keys"] == 1


def test_firebase_refinement_does_not_raise_public_sdk_info_to_low(monkeypatch):
    value = synthetic("firebase-default")
    register(monkeypatch, value)
    sf = SourceFile(Path("google-services.json"), "google-services.json", "config",
                    '{"current_key":"' + value + '"}')
    found = secrets.scan_file(sf)
    assert len(found) == 1 and found[0].severity == "info"
    assert checks.refine(found, {sf.rel: sf}) == 0
    assert found[0].severity == "info" and "client initialization" in found[0].description


def test_identification_is_exact_and_never_based_on_filename_or_prefix(monkeypatch):
    value = synthetic("exact")
    register(monkeypatch, value)
    for other in (value + " ", " " + value, value.lower(), synthetic("unknown"),
                  "FCM_DEFAULT_API_KEY_BASE64", "OneSignal", "a" * 10000, "مفتاح" * 20):
        assert public_client_keys.identify_public_client_key(other) is None


def test_exact_sdk_assessment_has_neutral_impact_and_no_live_test(monkeypatch):
    from sca.keyrisk import assess
    value = synthetic("assessment")
    digest = register(monkeypatch, value)
    item = {"service": "Google", "type": "Google API key", "severity": "info", "public": True,
            "advice": "public_sdk", "value_sha256": digest,
            "provenance": public_client_keys.key_for_digest(digest)}
    for actual in (value, ""):
        assessment = assess(item, {"status": "not_testable"}, is_app=True, value=actual)
        assert assessment["level"] == "info" and assessment["danger"] == 1.0
        assert assessment["damage"] == [] and assessment["damage_kinds"] == []
        assert assessment["testable"] is False and assessment["no_check"][0]
        assert assessment["provenance"]["sha256"] == digest
        assert "No app-owned privileged access" in assessment["impact"][0]
    # A raw different value cannot inherit a known digest or a caller-supplied label.
    unknown = assess(item, None, is_app=True, value=synthetic("different"))
    assert unknown["testable"] is True and "billing" in unknown["damage_kinds"]
