"""Provider-specific key context, precise evidence, and false-positive boundaries."""
import random
import string
from pathlib import Path

import pytest

from sca.engines import secrets
from sca.flutter import inventory
from sca.walker import SourceFile


def fake(size=40):
    rng = random.Random(size + 912)
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(size))


MAPS = [
    ("MAPTILER", "MapTiler", "maptilerApiKey", "https://api.maptiler.com/maps/streets/style.json?key="),
    ("GEOAPIFY", "Geoapify", "geoapifyApiKey", "https://api.geoapify.com/v1/geocode/search?text=Paris&apiKey="),
    ("HERE", "HERE", "hereApiKey", "https://geocode.search.hereapi.com/v1/geocode?q=Paris&apiKey="),
    ("TOMTOM", "TomTom", "tomtomApiKey", "https://api.tomtom.com/search/2/search/Paris.json?key="),
    ("LOCATIONIQ", "LocationIQ", "locationiqToken", "https://us1.locationiq.com/v1/search?q=Paris&key="),
]


def scan(text, name="client.js"):
    sf = SourceFile(Path(name), name, "javascript" if name.endswith(".js") else "config", text)
    findings = secrets.scan_file(sf)
    shown = inventory.build(None, [sf], findings, reveal_values=True)
    return sf, findings, shown


@pytest.mark.parametrize("rid,service,name,url", MAPS)
@pytest.mark.parametrize("source", ["assignment", "url"])
def test_contextual_map_keys_keep_exact_value_and_provider(rid, service, name, url, source):
    value = fake()
    text = f'const {name} = "{value}";' if source == "assignment" else f'const url = "{url}{value}&limit=1";'
    sf, findings, shown = scan(text)
    assert len(findings) == 1 and findings[0].rule_id == "MAPS-" + rid + "-001"
    key, = shown["keys"]
    assert key["value"] == value and key["service"] == service and key["advice"] == "maps"
    assert key["locations"] == [{"file": sf.rel, "line": 1}]
    assert value not in findings[0].snippet


@pytest.mark.parametrize("rid,service,name,url", MAPS)
def test_wrong_hosts_parameters_placeholders_and_bare_values_do_not_gain_provider_label(rid, service, name, url):
    value = fake()
    host, rest = url.split("/", 3)[2:]
    negatives = [
        value,
        f'https://{host}.evil.invalid/{rest}{value}',
        f'https://evil.invalid/{rest}{value}',
        url.replace("key=", "monkey=").replace("apiKey=", "notApiKey=") + value,
        url + "YOUR_API_KEY_GOES_HERE",
        f'{name} = process.env.PROVIDER_API_KEY;',
        f'{name} = "YOUR_API_KEY_GOES_HERE";',
        url + fake(140),
        url + fake(8),
    ]
    for text in negatives:
        _, findings, _ = scan(text)
        assert not any(f.rule_id == "MAPS-" + rid + "-001" for f in findings), text


def test_sambanova_named_key_and_existing_cerebras_onesignal_formats_are_named():
    samples = [
        ('SAMBANOVA_API_KEY = "' + fake(80) + '"', "SambaNova", "AI-SAMBANOVA-001"),
        ('const key = "csk-' + fake(48) + '"', "Cerebras", "BETTERLEAKS-cerebras-api-key"),
        ('const key = "os_v2_app_' + "".join(random.Random(92 + n).choice("abcdefghijklmnopqrstuvwxyz234567") for n in range(103)) + '"',
         "OneSignal", "BETTERLEAKS-onesignal-rich-authentication-token"),
    ]
    for text, service, rid in samples:
        _, findings, shown = scan(text)
        assert len(findings) == 1 and findings[0].rule_id == rid
        assert len(shown["keys"]) == 1 and shown["keys"][0]["service"] == service
        assert not shown["keys"][0]["public"]


@pytest.mark.parametrize("value,public,severity", [("pk." + fake(), True, "medium"), ("sk." + fake(), False, "high")])
def test_locationiq_client_and_management_tokens_are_distinct(value, public, severity):
    _, _, shown = scan('locationiqToken = "' + value + '"')
    key, = shown["keys"]
    assert key["value"] == value and key["service"] == "LocationIQ"
    assert key["public"] is public and key["severity"] == severity


def test_onesignal_public_uuid_and_provider_placeholders_are_not_secret_tokens():
    text = '\n'.join([
        'onesignal_app_id = "c0f820d4-e5b9-4c2f-a16d-972dd779e186";',
        'SAMBANOVA_API_KEY = "your-api-key-here";',
        'SAMBANOVA_API_KEY = os.environ["SAMBANOVA_API_KEY"];',
        'const key = "os_v2_app_YOUR_SECRET_KEY";',
    ])
    _, findings, shown = scan(text)
    assert not findings and not shown["keys"]
