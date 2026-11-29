"""Exact fingerprints of vendor-published client initialization keys.

These are not application-owned server secrets. Recognition says nothing about a
different key, current server restrictions, or the safety of the application's data.
Only digests and immutable source references are stored here, never key literals.
"""
from __future__ import annotations

import hashlib
from typing import Optional


PUBLIC_CLIENT_ADVICE = (
    "This exact value is a vendor-published SDK initialization key, not an app-owned "
    "server credential. Do not treat its presence as a leaked production secret. "
    "Review the app's own credentials, Firebase data rules and runtime authorization separately."
)
_ONESIGNAL_COMMIT = "1cb29538beaa12b8a19c9bc55d950800fea9f7f7"
PUBLIC_CLIENT_KEYS = {
    "943e04b6f840979797c979a5987dceda1d46d5df174d4d5b18c2a61fb2f4bd87": {
        "library": "OneSignal",
        "symbol": "PushRegistratorFCM.FCM_DEFAULT_API_KEY_BASE64",
        "commit": _ONESIGNAL_COMMIT,
        "source": "https://raw.githubusercontent.com/OneSignal/OneSignal-Android-SDK/"
                  + _ONESIGNAL_COMMIT + "/OneSignalSDK/onesignal/notifications/src/main/java/"
                  "com/onesignal/notifications/internal/registration/impl/PushRegistratorFCM.kt",
        "reference": "https://github.com/OneSignal/OneSignal-Android-SDK/issues/2257",
    },
}


def key_for_digest(digest: str) -> Optional[dict]:
    item = PUBLIC_CLIENT_KEYS.get(digest)
    if item is None:
        return None
    return {**item, "sha256": digest, "digest_kind": "exact_ascii_sha256",
            "title": "Known public SDK client key (%s)" % item["library"]}


def identify_public_client_key(value: str) -> Optional[dict]:
    if not isinstance(value, str) or not 16 <= len(value) <= 256:
        return None
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError:
        return None
    return key_for_digest(hashlib.sha256(raw).hexdigest())


def client_key_description(item: dict) -> str:
    return ("This value exactly matches the published %s SDK client initialization key "
            "%s. SHA-256: %s. Source: %s. %s" %
            (item["library"], item["symbol"], item["sha256"], item["source"],
             PUBLIC_CLIENT_ADVICE))
