"""Tests for the AI key rules, sca/keyrisk.py (identification, live checks, danger) and the
key check results kept with a scan. No request leaves the machine: the live checks get a
fake opener. Fake keys are built at run time (GitHub blocks pushes with real-looking keys)."""
import io
import json
import random
import string
from pathlib import Path
from urllib.error import HTTPError

import pytest

from sca import keyrisk
from sca.engines import secrets
from sca.walker import SourceFile

ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def fake(chars: str, n: int, seed: int = 7) -> str:
    rnd = random.Random(seed * 1000 + n)
    return "".join(rnd.choice(chars) for _ in range(n))


AI_KEYS = {
    "AI-GROQ-001": ("gsk_" + fake(ALNUM, 52), "groq"),
    "AI-XAI-001": ("xai-" + fake(ALNUM, 80), "xai"),
    "AI-OPENROUTER-001": ("sk-or-v1-" + fake(HEX, 64), "openrouter"),
    "AI-REPLICATE-001": ("r8_" + fake(ALNUM, 37), "replicate"),
    "AI-FIREWORKS-001": ("fw_" + fake(ALNUM, 30), "fireworks"),
    "AI-ELEVENLABS-001": ("sk_" + fake(HEX, 48), "elevenlabs"),
    "AI-LANGSMITH-001": ("lsv2_pt_" + fake(HEX, 32) + "_" + fake(HEX, 10), "langsmith"),
    "AI-PINECONE-001": ("pcsk_" + fake(ALNUM, 70), "pinecone"),
    "AI-TOGETHER-001": ("tgp_v1_" + fake(ALNUM, 50), "together"),
}
NAMED_KEYS = {          # formats without a prefix: recognised by the name next to them
    "AI-DEEPSEEK-001": ('DEEPSEEK_API_KEY = "%s"', "sk-" + fake(HEX, 32), "deepseek"),
    "AI-MISTRAL-001": ('mistralApiKey: "%s",', fake(ALNUM, 32), "mistral"),
    "AI-TOGETHER-002": ('TOGETHER_API_KEY = "%s"', fake(HEX, 64), "together"),
    "AI-AZURE-OPENAI-001": ('AZURE_OPENAI_KEY = "%s"', fake(HEX, 32), "azure_openai"),
    "AI-OPENAI-CTX-001": ('const openaiKey = "%s";', "sk-" + fake(ALNUM, 40), "openai"),
    "AI-VOICE-STT-001": ('DEEPGRAM_KEY = "%s"', fake(HEX, 40), "speech"),
}


def scan_line(line: str, name: str = "a.py"):
    language = {"py": "python", "js": "javascript", "kt": "kotlin", "dart": "dart"}.get(
        name.rsplit(".", 1)[-1], "config")
    return secrets.scan_file(SourceFile(Path(name), name, language, line + "\n"))


# ------------------------------------------------------------------ rules
@pytest.mark.parametrize("rule_id", sorted(AI_KEYS))
def test_ai_key_rules_find_their_keys_in_code_and_in_apps(rule_id):
    value, _ = AI_KEYS[rule_id]
    for line, name in (('api_key = "%s"' % value, "a.py"),
                       ('const KEY = "%s";' % value, "a.js"),
                       ('val key = "%s"' % value, "Main.kt"),
                       (value, "classes.dex")):                 # a string of compiled code
        found = scan_line(line, name)
        assert [f.rule_id for f in found] == [rule_id], (name, found)
        assert value not in found[0].snippet                   # masked in what is reported


@pytest.mark.parametrize("rule_id", sorted(NAMED_KEYS))
def test_ai_keys_without_prefix_are_found_next_to_their_name(rule_id):
    template, value, _ = NAMED_KEYS[rule_id]
    assert [f.rule_id for f in scan_line(template % value)] == [rule_id]


def test_ai_key_rules_ignore_environment_lookups_and_plain_words():
    for line in ('groq_key = os.environ["GROQ_API_KEY"]', 'model = "mistral-large-latest"',
                 'const fw_version = "1.2.3";', 'client = Together()',
                 'DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")'):
        assert scan_line(line) == [], line


def test_the_inventory_names_ai_services_and_gives_ai_advice():
    from sca.flutter import inventory
    from sca.models import Finding
    value = AI_KEYS["AI-GROQ-001"][0]
    sf = SourceFile(Path("lib/main.dart"), "lib/main.dart", "dart",
                    "const groq = '%s';\n" % value)
    sf.secret_values = [value]
    found = secrets.scan_file(sf)
    apis = inventory.build(None, [sf], found)
    key = apis["keys"][0]
    assert key["service"] == "Groq" and key["advice"] == "ai"
    assert value not in json.dumps(apis)
    assert isinstance(found[0], Finding)


# ------------------------------------------------------------------ identification
@pytest.mark.parametrize("rule_id", sorted(AI_KEYS))
def test_prefixed_keys_name_their_provider(rule_id):
    value, provider = AI_KEYS[rule_id]
    assert keyrisk.identify(value).id == provider


@pytest.mark.parametrize("rule_id", sorted(NAMED_KEYS))
def test_keys_without_prefix_need_the_provider_name(rule_id):
    _, value, provider = NAMED_KEYS[rule_id]
    assert keyrisk.identify(value, [rule_id]).id == provider
    if provider not in ("openai",):
        assert keyrisk.identify(value) is None or keyrisk.identify(value).id != provider


def test_known_service_formats_and_static_kinds():
    assert keyrisk.identify("AIza" + fake(ALNUM, 35)).id == "google"
    assert keyrisk.identify("ghp_" + fake(ALNUM, 36)).id == "github"
    assert keyrisk.identify("sk_live_" + fake(ALNUM, 24)).id == "stripe"
    assert keyrisk.identify("123456789:AA" + fake(ALNUM, 33)).id == "telegram"
    assert keyrisk.identify("AKIA" + fake(string.ascii_uppercase, 16)).id == "aws"
    assert keyrisk.identify("", ["Private key embedded in source"]) is None
    assert keyrisk.static_kind({"advice": "private_key"}) == "private_key"
    assert keyrisk.static_kind({"service": "Password"}) == "password"
    assert keyrisk.static_kind({"advice": "jwt"}) == "jwt"


# ------------------------------------------------------------------ live checks
class Reply(io.BytesIO):
    def __init__(self, code, body):
        super().__init__(json.dumps(body).encode() if not isinstance(body, bytes) else body)
        self.code = code
        self.headers = {}


class Opener:
    def __init__(self, code=200, body=None):
        self.code, self.body, self.requests = code, body if body is not None else {}, []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if self.code >= 400:
            raise HTTPError(request.full_url, self.code, "x", {}, io.BytesIO(
                json.dumps(self.body).encode()))
        return Reply(self.code, self.body)


def test_a_working_key_is_valid_and_the_key_is_never_kept():
    value = AI_KEYS["AI-GROQ-001"][0]
    opener = Opener(200, {"data": [{"id": "llama-3"}, {"id": "mixtral"}], "echo": value})
    evidence = keyrisk.live_check(value, keyrisk.BY_ID["groq"], opener)
    assert evidence["status"] == "valid" and evidence["account"]["items"] == 2
    assert value not in json.dumps(evidence) and "[key]" in evidence["response_excerpt"]
    request = opener.requests[0]
    assert request.full_url == "https://api.groq.com/openai/v1/models"
    assert request.get_header("Authorization") == "Bearer " + value
    assert request.get_method() == "GET"


@pytest.mark.parametrize("code,status", [(401, "invalid"), (403, "restricted"),
                                         (429, "error"), (500, "error")])
def test_refused_keys(code, status):
    value = AI_KEYS["AI-OPENROUTER-001"][0]
    evidence = keyrisk.live_check(value, keyrisk.BY_ID["openrouter"], Opener(code, {"error": 1}))
    assert evidence["status"] == status and evidence["http_status"] == code


def test_a_200_without_the_expected_field_is_no_proof():
    evidence = keyrisk.live_check("gsk_" + fake(ALNUM, 52), keyrisk.BY_ID["groq"],
                                  Opener(200, {"html": "login page"}))
    assert evidence["status"] == "error"


def test_each_provider_gets_the_key_the_way_it_expects():
    anthropic = Opener(200, {"data": []})
    keyrisk.live_check("sk-ant-api03-" + fake(ALNUM, 93) + "AA", keyrisk.BY_ID["anthropic"],
                       anthropic)
    request = anthropic.requests[0]
    assert request.get_header("X-api-key").startswith("sk-ant-")
    assert request.get_header("Anthropic-version") == "2023-06-01"
    mapbox = Opener(200, {"code": "TokenValid"})
    keyrisk.live_check("pk.eyJ" + fake(ALNUM, 20) + "." + fake(ALNUM, 20),
                       keyrisk.BY_ID["mapbox"], mapbox)
    assert "access_token=pk.eyJ" in mapbox.requests[0].full_url
    telegram = Opener(200, {"result": {"id": 1}})
    token = "123456789:AA" + fake(ALNUM, 33)
    evidence = keyrisk.live_check(token, keyrisk.BY_ID["telegram"], telegram)
    assert telegram.requests[0].full_url.startswith("https://api.telegram.org/bot123456789:AA")
    assert token not in json.dumps(evidence) and evidence["status"] == "valid"
    mailgun = Opener(200, {"items": []})
    keyrisk.live_check("key-" + fake(HEX, 32), keyrisk.BY_ID["mailgun"], mailgun)
    assert mailgun.requests[0].get_header("Authorization").startswith("Basic ")
    with pytest.raises(ValueError):
        keyrisk.live_check("pplx-" + fake(ALNUM, 48), keyrisk.BY_ID["perplexity"], Opener())


def test_every_live_check_goes_to_the_provider_over_https():
    for provider in keyrisk.PROVIDERS:
        if provider.check:
            assert provider.check.url.startswith("https://"), provider.id
            assert provider.check.method == "GET", provider.id     # read-only requests


def test_aws_key_pair_is_checked_with_a_signed_identity_request():
    access, secret = "AKIA" + fake(string.ascii_uppercase, 16), fake(ALNUM + "/+", 40)
    body = b"<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012" \
           b"</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
    opener = Opener(200, body)
    evidence = keyrisk.aws_check(access, secret, opener)
    assert evidence["status"] == "valid" and evidence["account"]["account"] == "1234…"
    request = opener.requests[0]
    assert request.full_url == "https://sts.amazonaws.com/"
    assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256 Credential=" + access)
    assert secret not in json.dumps(evidence)


# ------------------------------------------------------------------ danger
def key(**fields):
    base = {"rule_id": "AI-GROQ-001", "type": "Groq API key", "service": "Groq",
            "severity": "high", "advice": "ai", "locations": [{"file": "lib/api.dart", "line": 3}]}
    base.update(fields)
    return base


def test_danger_follows_the_live_result_and_where_the_key_is():
    value = AI_KEYS["AI-GROQ-001"][0]
    untested = keyrisk.assess(key(), None, is_app=True, value=value)
    working = keyrisk.assess(key(), {"status": "valid"}, is_app=True, value=value)
    rejected = keyrisk.assess(key(), {"status": "invalid"}, is_app=True, value=value)
    in_tests = keyrisk.assess(key(locations=[{"file": "test/api_test.dart", "line": 1}]),
                              None, value=value)
    assert working["danger"] > untested["danger"] > rejected["danger"]
    assert working["level"] == "critical" and rejected["level"] in ("low", "info")
    assert in_tests["danger"] < untested["danger"]
    assert untested["provider"] == "groq" and untested["category"] == "ai"
    assert "billing" in untested["damage_kinds"] and len(untested["damage"][0]) == 2
    assert untested["impact"][1]                       # Arabic text of the impact
    assert any("app package" in r[0] for r in untested["reasons"])


def test_keys_without_a_service_get_an_assessment_too():
    fixture = keyrisk.assess({"service": "Netty", "type": "Known public SDK test private key",
                              "severity": "info", "public": True, "advice": "public_fixture"},
                             {"status": "not_testable"}, is_app=True)
    assert fixture["level"] == "info" and fixture["no_check"][0]
    private = keyrisk.assess({"service": "Private key", "advice": "private_key",
                              "severity": "critical"}, {"status": "not_testable"}, is_app=True)
    assert private["level"] == "critical" and private["category"] == "private_key"
    assert "identity" in private["damage_kinds"]
    role = keyrisk.assess({"service": "Supabase", "severity": "high", "advice": "service_role",
                           "claims": {"role": "service_role"}}, None)
    assert role["danger"] >= 9


def test_the_key_reference_is_the_same_with_raw_and_masked_values():
    raw = key(value="gsk_" + fake(ALNUM, 52))
    masked = key(value="gsk_****************xy")
    assert keyrisk.key_ref(raw) == keyrisk.key_ref(masked)
    assert keyrisk.key_ref(key(locations=[{"file": "b.dart", "line": 1}])) != keyrisk.key_ref(raw)


# ------------------------------------------------------------------ kept with the scan
def test_key_check_results_are_kept_in_the_history(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_DATA_DIR", str(tmp_path / "data"))
    from sca.pipeline import ScanOptions, run_scan
    from sca.storage import Storage
    project = tmp_path / "p"
    project.mkdir()
    value = AI_KEYS["AI-OPENROUTER-001"][0]
    (project / "client.js").write_text('const OPENROUTER = "%s";\n' % value, encoding="utf-8")
    storage = Storage()
    result = run_scan(str(project), ScanOptions(use_ml=False, use_bandit=False,
                                                use_semgrep=False, use_gitleaks=False,
                                                keep_decoded=True),      # as the web server
                      storage=storage)
    assert result.scan_id
    result.key_checks = {"abc": {"status": "valid", "assessment": {"danger": 9.5}}}
    assert storage.update_scan(result)
    again = storage.load_scan(result.scan_id)
    assert again.key_checks == result.key_checks
    assert value not in json.dumps(again.to_dict())
    from sca.web import views
    keys = views.inventory_view(again)["keys"]
    assert keys and keys[0]["assessment"]["provider"] == "openrouter"
    assert "AI-OPENROUTER-001" in keys[0]["rules"] and keys[0]["ref"]
