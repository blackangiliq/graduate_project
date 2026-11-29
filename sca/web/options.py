"""The scan settings of the web interface (GET /api/scan-options, POST /api/scans).

The labels and help texts come from sca.ui.texts.SETTINGS, like the dashboard's. The AI
fields of a scan (provider, address, key, model) are not scan options: a scan uses the AI
settings of the server (GET/PUT /api/ai/config)."""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from ..ui import texts
from .routes import bad_request

HOSTED_NOTE = "Not available on the hosted service."
# key, type, default (None: computed), minimum, maximum, step, local only
SPECS = [
    ("use_rules", "bool", True, None, None, None, False),
    ("use_ast", "bool", True, None, None, None, False),
    ("use_secrets", "bool", True, None, None, None, False),
    ("use_bandit", "bool", None, None, None, None, True),
    ("use_semgrep", "bool", None, None, None, None, True),
    ("use_gitleaks", "bool", None, None, None, None, True),
    ("use_flutter", "bool", True, None, None, None, False),
    ("use_taint_lite", "bool", True, None, None, None, False),
    ("apk_tools", "bool", None, None, None, None, False),
    ("exclude_dirs", "text", "", None, None, None, False),
    ("use_ml", "bool", None, None, None, None, True),
    ("use_llm", "bool", False, None, None, None, True),
    ("deep", "bool", False, None, None, None, True),
    ("llm_max", "int", 30, 5, 200, 5, True),
    ("deep_max_files", "int", 10, 1, 50, 1, True),
    ("llm_timeout", "int", 180, 30, 600, 30, True),
    ("strict", "bool", False, None, None, None, False),
    ("skip_tests", "bool", False, None, None, None, False),
    ("use_feedback", "bool", True, None, None, None, True),
    ("save_scan", "bool", True, None, None, None, True),
]
KEYS = [spec[0] for spec in SPECS]


def _tools(state) -> Dict[str, Any]:
    def compute() -> Dict[str, Any]:
        from ..engines import external
        from ..flutter import tools as app_tools
        found = app_tools.availability()
        return {"external": {k: bool(v) for k, v in external.availability().items()},
                "apk_tools": {name: bool(found.get(name)) for name in ("jadx", "apksigner")}}
    return state.cached("tools", 30, compute)


def capabilities(state) -> Dict[str, Any]:
    from ..ai.classifier import SKLEARN_AVAILABLE
    tools = _tools(state)
    return {"sklearn": bool(SKLEARN_AVAILABLE),
            "external": tools["external"] if not state.hosted else
            {name: False for name in tools["external"]},
            "apk_tools": tools["apk_tools"]}


def describe(state) -> List[Dict[str, Any]]:
    caps = capabilities(state)
    external = caps["external"]
    absent = [name for name, found in caps["apk_tools"].items() if not found]
    out = []
    for key, kind, default, low, high, step, local in SPECS:
        setting = texts.SETTINGS.get(key) or {"group": ("", ""), "label": (key, key),
                                              "help": ("", "")}
        available, note = True, ""
        if key in ("use_bandit", "use_semgrep", "use_gitleaks"):
            name = key[4:]
            default = available = bool(external.get(name))
            note = "" if available else "not installed"
        elif key == "apk_tools":
            available = len(absent) < 2
            default = state.hosted and available
            note = ("not installed" if len(absent) == 2 else
                    "%s not installed" % absent[0] if absent else "")
        elif key == "use_ml":
            default = available = caps["sklearn"]
            note = "" if available else "scikit-learn is not installed"
        elif key in ("use_llm", "deep"):
            note = "needs a working AI provider (see /api/ai/check)"
        if local and state.hosted:
            available, default, note = False, False if kind == "bool" else default, HOSTED_NOTE
        item: Dict[str, Any] = {
            "key": key, "group": list(setting["group"]), "label": list(setting["label"]),
            "help": list(setting["help"]), "default": default, "type": kind,
            "available": bool(available), "note": note}
        if kind == "int":
            item.update(min=low, max=high, step=step)
        if key == "exclude_dirs":
            item["placeholder"] = "docs, third_party"
        out.append(item)
    return out


def values(state, given: Mapping[str, Any]) -> Dict[str, Any]:
    """The option values of a scan request: defaults, then the given values (checked)."""
    if not isinstance(given, Mapping):
        raise bad_request("options must be an object")
    unknown = sorted(set(given) - set(KEYS))
    if unknown:
        raise bad_request("Unknown scan options: %s" % ", ".join(unknown))
    specs = {item["key"]: item for item in describe(state)}
    out: Dict[str, Any] = {}
    for key in KEYS:
        spec = specs[key]
        value = given.get(key, spec["default"])
        if spec["type"] == "bool":
            if not isinstance(value, bool):
                raise bad_request("%s must be true or false" % key)
        elif spec["type"] == "int":
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not spec["min"] <= value <= spec["max"]:
                raise bad_request("%s must be a whole number from %d to %d"
                                  % (key, spec["min"], spec["max"]))
        elif spec["type"] == "text":
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            if not isinstance(value, str) or len(value) > 2000:
                raise bad_request("%s must be text" % key)
        if not spec["available"] and spec["type"] == "bool":
            value = False                     # a missing tool, or the hosted service
        out[key] = value
    return out


def scan_options(state, chosen: Mapping[str, Any], *, lang: str, save: bool):
    """The ScanOptions of a scan, as app.py builds them."""
    from ..ai.llm import DEFAULT_MODEL
    from ..ai.providers import PRESETS
    from ..pipeline import ScanOptions
    hosted = state.hosted
    options = ScanOptions(
        use_rules=chosen["use_rules"], use_ast=chosen["use_ast"],
        use_secrets=chosen["use_secrets"], use_bandit=chosen["use_bandit"] and not hosted,
        use_semgrep=chosen["use_semgrep"] and not hosted,
        use_gitleaks=chosen["use_gitleaks"] and not hosted, lang=lang,
        strict=chosen["strict"], include_tests=not chosen["skip_tests"],
        use_taint_lite=chosen["use_taint_lite"], use_flutter=chosen["use_flutter"],
        apk_tools=chosen["apk_tools"], use_feedback=chosen["use_feedback"] and not hosted,
        save=save and not hosted, use_ml=chosen["use_ml"] and not hosted, keep_decoded=True,
        exclude_dirs=[d.strip() for d in chosen["exclude_dirs"].split(",") if d.strip()])
    if not hosted:
        config = state.ai_config()
        preset = config.preset if config.preset in PRESETS else "custom"
        options.use_llm = chosen["use_llm"]
        options.llm_provider = preset
        options.llm_base_url = config.base_url or PRESETS[preset]["base_url"]
        options.llm_api_key = config.api_key
        options.llm_model = config.model or (DEFAULT_MODEL if preset == "ollama" else "")
        options.llm_max_findings = chosen["llm_max"]
        options.llm_deep_scan = chosen["deep"] and chosen["use_llm"]
        options.llm_deep_max_files = chosen["deep_max_files"]
        options.llm_timeout = chosen["llm_timeout"]
    return options


def recorded(chosen: Mapping[str, Any], lang: str, save: bool) -> Dict[str, Any]:
    """What the server remembers about how a scan was run (never the AI key)."""
    out = dict(chosen)
    out.update(lang=lang, save=save)
    return out


def optional_bool(data: Mapping[str, Any], key: str) -> Optional[bool]:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise bad_request("%s must be true or false" % key)
    return value
