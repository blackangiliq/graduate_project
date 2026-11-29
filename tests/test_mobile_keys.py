"""Accuracy of key detection in Android/Flutter app packages: AI and service keys hidden in
every place an app keeps them (compiled Dart strings in libapp.so, DEX string tables,
Android string resources, assets, a bundled .env) are each found once, named with their
service, masked, and given a danger assessment. Fake keys are built at run time."""
import json
import random
import string

import pytest

from flutter_kit import build_apk
from sca import keyrisk
from sca.pipeline import ScanOptions, scan_project

ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def fake(chars, n, seed):
    rnd = random.Random(seed)
    return "".join(rnd.choice(chars) for _ in range(n))


KEYS = {   # place in the app -> (key, provider, rule)
    "dart": ("gsk_" + fake(ALNUM, 52, 1), "groq", "AI-GROQ-001"),
    "dex": ("sk-or-v1-" + fake(HEX, 64, 2), "openrouter", "AI-OPENROUTER-001"),
    "resource": ("xai-" + fake(ALNUM, 80, 3), "xai", "AI-XAI-001"),
    "asset": ("r8_" + fake(ALNUM, 37, 4), "replicate", "AI-REPLICATE-001"),
    "env": ("pcsk_" + fake(ALNUM, 70, 5), "pinecone", ""),     # the .env rule reports it
    "google": ("AIza" + fake(ALNUM, 35, 6), "google", ""),
}


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    folder = tmp_path_factory.mktemp("apk")
    apk = build_apk(
        extra_strings=[KEYS["dart"][0], "https://api.groq.com/openai/v1/chat/completions"],
        dex_strings=[KEYS["dex"][0], "https://openrouter.ai/api/v1"],
        strings={"xai_key": KEYS["resource"][0], "maps_key": KEYS["google"][0]},
        assets={"flutter_assets/assets/config.json":
                json.dumps({"replicate": KEYS["asset"][0]}),
                "flutter_assets/.env": "PINECONE_API_KEY=%s\nAPP_NAME=demo\n" % KEYS["env"][0]})
    path = folder / "app-release.apk"
    path.write_bytes(apk)
    result, files = scan_project(str(path), ScanOptions(save=False, use_ml=False,
                                                        use_bandit=False, use_semgrep=False,
                                                        use_gitleaks=False, keep_decoded=True))
    return result


@pytest.mark.parametrize("place", sorted(KEYS))
def test_every_key_in_the_app_is_found_and_named(scanned, place):
    value, provider, rule = KEYS[place]
    apis = scanned.visible_apis
    keys = [k for k in apis["keys"] if k.get("value") == value]
    assert len(keys) == 1, (place, [k.get("type") for k in apis["keys"]])
    item = keys[0]
    assessment = keyrisk.assess(item, None, is_app=True, value=value)
    assert assessment["provider"] == provider, (place, item)
    if rule:
        assert item.get("rule_id") == rule or rule in json.dumps(
            [f.rule_ids for f in scanned.findings])
    # the stored inventory and the findings never hold the value
    stored = json.dumps(scanned.app.get("apis", {})) + json.dumps(
        [f.to_dict() for f in scanned.findings])
    assert value not in stored


def test_ai_keys_inside_an_app_are_dangerous_and_testable(scanned):
    for place in ("dart", "dex", "resource", "asset", "env"):
        value, provider, _ = KEYS[place]
        item = next(k for k in scanned.visible_apis["keys"] if k.get("value") == value)
        assessment = keyrisk.assess(item, None, is_app=True, value=value)
        assert assessment["category"] == "ai" and assessment["level"] in ("high", "critical")
        assert assessment["testable"] and "billing" in assessment["damage_kinds"]
        assert any("app package" in r[0] for r in assessment["reasons"])


def test_no_key_is_reported_twice(scanned):
    values = [k.get("value") for k in scanned.visible_apis["keys"]]
    assert len(values) == len(set(values))
