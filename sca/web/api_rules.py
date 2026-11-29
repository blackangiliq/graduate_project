"""The rules of the JSON API (sca.rulebook): list, read, create, change, switch on and off,
check, try an expression, try a draft rule on a scan's files, export and import."""
from __future__ import annotations

import fnmatch
from typing import Any, Dict, List

from .. import rulebook
from ..engines import rules_engine
from ..walker import RULE_LANGUAGE, rule_extensions
from . import views
from .routes import Reply, Request, bad_request, need, not_found, route

ORIGIN_LABEL = {"builtin": "Built in", "imported": "Imported", "learned": "Learned",
                "custom": "Your own"}
MAX_PROJECT_MATCHES = 200
MAX_PROJECT_LINES = 200_000
SKIPPED_ORIGINS = ("strings", "placeholder")
# the help texts of the rule fields (sca/ui/rules_tab.py)
FIELDS = [
    ("id", "Rule id", "A unique name: letters, digits, '-', '_' or '.'."),
    ("title", "Title", "Short description shown in the findings list."),
    ("languages", "Languages", "The languages the rule applies to. 'any' means every file. "
     "TypeScript also uses the JavaScript rules, and Kotlin the Java rules."),
    ("cwe", "Weakness (CWE)", "The kind of weakness as a CWE number, for example CWE-89 for SQL "
     "injection. It decides the explanation, the fix text and the OWASP category shown with "
     "the finding."),
    ("severity", "Severity", "How bad the weakness is if it is real. It weighs on the score."),
    ("confidence", "Confidence", "How sure the rule is on its own, from 0 to 1. Lower it for a "
     "rule that is often wrong; your reviews also move it automatically."),
    ("files", "Files (optional: name patterns separated by commas)", "The rule reads only the "
     "files of its languages whose path or name matches one of these patterns. Leave it empty "
     "for every file of its languages."),
    ("pattern", "Pattern (regular expression that marks a vulnerable line)", "Python "
     "regular-expression syntax. The rule reports a code line when this matches it."),
    ("exclude", "Exclude (optional: if this also matches, the line is ignored)", "Use it to "
     "describe the safe variant of the same call, instead of making the pattern complicated."),
    ("ignore_case", "Ignore upper/lower case", ""),
    ("near", "Context (optional: must match a neighbouring line)", "Use it when the pattern "
     "alone is ordinary code and the lines around it make it a weakness, for example a random "
     "number used near the word token."),
    ("within", "Within lines", "How many lines above and below are searched for the context."),
    ("requires_taint", "Only when user input is traced to the line", "For rules that name a "
     "common function (opening a file, running a query): the rule stays silent unless a "
     "variable on the line was filled from the request a few lines earlier."),
    ("message", "Why it is dangerous (optional)", ""),
    ("fix", "How to fix it (optional)", ""),
    ("examples_vulnerable", "Lines the rule must match (one per line)", "Checked every time the "
     "rule is saved, so a later edit cannot silently break it."),
    ("examples_safe", "Lines the rule must NOT match (one per line)", ""),
]


def rule_path(rule) -> str:
    if not rule.file or "/" in rule.file:
        return rule.file
    return ("sca/rules/imported/" if rule.origin == "imported" else "sca/rules/") + rule.file


def file_types(rule) -> List[str]:
    if rule.files:
        return list(rule.files)
    files, pages = rule_extensions(rule.languages)
    return files + (["<script> of %s" % " ".join(pages)] if pages else [])


def row(rule) -> Dict[str, Any]:
    return {"id": rule.id, "title": rule.title, "languages": list(rule.languages),
            "cwe": rule.cwe, "severity": rule.severity, "confidence": rule.confidence,
            "origin": rule.origin, "enabled": rule.enabled, "edited": rule.edited,
            "kind": rule.kind, "file": rule_path(rule), "file_types": file_types(rule),
            "source": rule.source}


def detail(rule, storage) -> Dict[str, Any]:
    from ..learn import feedback
    data = rule.as_dict()
    data["file"] = rule_path(rule)
    data["file_types"] = file_types(rule)
    data["shipped"] = rulebook.shipped_raw(rule.id) if rule.origin in ("builtin", "imported") \
        and rule.edited else None
    stats = storage.rule_stats().get(rule.id)
    if stats:
        data["stats"] = {"tp": stats["tp"], "fp": stats["fp"],
                         "adjusted_confidence": round(feedback.adjusted_confidence(
                             rule.confidence, stats["tp"], stats["fp"]), 2),
                         "quarantined": feedback.is_quarantined(rule.confidence, stats["tp"],
                                                                stats["fp"])}
    else:
        data["stats"] = None
    return data


def _rule(rule_id: str):
    rule = rules_engine.get_rule(rule_id)
    if rule is None:
        raise not_found("No rule with id %s" % rule_id)
    return rule


def _error(exc: rulebook.RuleError):
    message = str(exc)
    return not_found(message) if message.startswith("No rule with id") else bad_request(message)


def _fields(data: Dict[str, Any]) -> Dict[str, Any]:
    """A rule body: text lists may come as text with one entry per line."""
    raw = dict(data.get("rule") if isinstance(data.get("rule"), dict) else data)
    for key in ("examples_vulnerable", "examples_safe"):
        if isinstance(raw.get(key), str):
            raw[key] = [line for line in raw[key].splitlines() if line.strip()]
    if isinstance(raw.get("languages"), str):
        raw["languages"] = [x.strip() for x in raw["languages"].split(",") if x.strip()]
    return raw


def _checks(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = [{"name": error.split(":", 1)[0] if ":" in error else "error", "passed": False,
            "detail": error} for error in report.get("errors", [])]
    out += [{"name": "warning", "passed": True, "detail": warning}
            for warning in report.get("warnings", [])]
    return out


# ------------------------------------------------------------------ read
@route("GET", "/api/rules/meta", local=True)
def rules_meta(request: Request) -> Dict[str, Any]:
    from ..cwe import info
    from ..models import SEVERITIES
    cwes = sorted({r.cwe for r in rules_engine.all_rules() if r.cwe},
                  key=lambda c: int(c.split("-")[1]) if c.split("-")[-1].isdigit() else 10 ** 6)
    return {"languages": rulebook.LANGUAGES, "severities": list(SEVERITIES),
            "origins": list(rules_engine.ORIGINS),
            "origin_labels": {k: views.pair(v) for k, v in ORIGIN_LABEL.items()},
            "cwes": [{"id": c, "name": info(c)["name"], "owasp": info(c)["owasp"]} for c in cwes],
            "file_types": {language: rule_extensions([language])[0]
                           for language in rulebook.LANGUAGES},
            "template": rulebook.TEMPLATE,
            "fields": [{"key": key, "label": views.pair(label), "help": views.pair(text)}
                       for key, label, text in FIELDS],
            "summary": rulebook.summary(), "editable": list(rules_engine.EDITABLE)}


@route("GET", "/api/rules", local=True)
def rules_list(request: Request) -> Dict[str, Any]:
    origin = request.q("origin") or None
    language = request.q("language") or None
    cwe = request.q("cwe") or None
    state = request.q("state") or None
    kind = request.q("kind") or None
    if origin and origin not in rules_engine.ORIGINS:
        raise bad_request("origin: one of %s" % ", ".join(rules_engine.ORIGINS))
    if state not in (None, "enabled", "disabled", "edited"):
        raise bad_request("state: enabled, disabled or edited")
    if kind not in (None, "pattern", "secret"):
        raise bad_request("kind: pattern or secret")
    shown = rulebook.list_rules(origin=origin, language=language, cwe=cwe, kind=kind,
                                enabled={"enabled": True, "disabled": False}.get(state or ""),
                                text=request.q("q"))
    if state == "edited":
        shown = [r for r in shown if r.edited]
    return {"rules": [row(r) for r in shown], "total": len(rules_engine.all_rules()),
            "summary": rulebook.summary()}


@route("GET", "/api/rules/export", local=True)
def rules_export(request: Request) -> Reply:
    origin = request.q("origin") or "all"
    ids_text = request.q("ids")
    ids = [i for i in ids_text.split(",") if i] if ids_text else None
    if origin not in ("all", "custom", "learned", "builtin", "imported"):
        raise bad_request("origin: custom, learned or all")
    text = rulebook.export_yaml(ids, None if origin == "all" else origin)
    name = "sca-rules.yaml" if ids else "sca-%s-rules.yaml" % origin
    return Reply.attachment(text, name, "text/yaml; charset=utf-8")


@route("GET", "/api/rules/<rule_id>", local=True)
def rule_get(request: Request) -> Dict[str, Any]:
    return detail(_rule(request.params["rule_id"]), request.state.storage())


# ------------------------------------------------------------------ try and check
@route("POST", "/api/rules/check", local=True)
def rule_check(request: Request) -> Dict[str, Any]:
    data = request.json()
    raw = _fields(data)
    replacing = data.get("replacing") if isinstance(data.get("replacing"), str) else None
    report = rulebook.check(raw, request.state.storage(), replacing)
    return {**report, "checks": _checks(report)}


@route("POST", "/api/rules/try", local=True)
def rule_try(request: Request) -> Dict[str, Any]:
    data = request.json()
    pattern = need(data, "pattern", str, default="").strip()
    exclude = need(data, "exclude", str, default="").strip()
    ignore_case = bool(need(data, "ignore_case", bool, default=False))
    code = need(data, "code", str, default="")
    if not pattern or not code.strip():
        raise bad_request("Give an expression and some code.")
    lines, error = rulebook.try_rule(pattern, exclude, ignore_case, code)
    return {"lines": lines or [], "error": error, "total": len(code.splitlines()),
            "ok": lines is not None}


def _applies(rule: Dict[str, Any], path: str, language: str) -> bool:
    """rules_engine.scan_file's choice of the files a rule reads: the files of its
    languages, narrowed by its file patterns; a build script ("data") gets the rules that
    name its files."""
    languages = rule.get("languages") or []
    language_ok = ("any" in languages or language in languages
                   or RULE_LANGUAGE.get(language, language) in languages)
    files = rule_engine_files(rule.get("files"))
    if not files:
        return language_ok
    if not (language_ok or language == "data"):
        return False
    lower = path.replace("\\", "/").lower()
    name = lower.rsplit("/", 1)[-1]
    for glob in files:
        glob = glob.replace("\\", "/").lower()
        globs = (glob, glob[3:]) if glob.startswith("**/") else (glob,)
        if any(fnmatch.fnmatchcase(target, g) for g in globs for target in (lower, name)):
            return True
    return False


def rule_engine_files(value: Any) -> List[str]:
    return rules_engine.file_patterns(value) if value else []


@route("POST", "/api/rules/try-project", local=True)
def rule_try_project(request: Request) -> Dict[str, Any]:
    from ..learn import sandbox
    data = request.json()
    raw = rulebook.normalise(_fields(data))
    sid = need(data, "sid", str, required=True)
    pattern = str(raw.get("pattern") or "").strip()
    if not pattern:
        raise bad_request("pattern: missing")
    entry = request.state.results.get(sid)
    with entry.lock:
        previews = dict(entry.result.decoded_files)
    if not previews:
        raise bad_request("This scan has no file snapshot. Rescan it to try a rule on its files.")
    sites, lines = [], []
    for path, file in sorted(previews.items()):
        if file.origin in SKIPPED_ORIGINS or not _applies(raw, path, file.language):
            continue
        for number, text in enumerate(file.lines, start=1):
            if len(text) > rules_engine.MAX_LINE_LENGTH:
                continue
            sites.append((path, number))
            lines.append(text)
            if len(lines) >= MAX_PROJECT_LINES:
                break
        if len(lines) >= MAX_PROJECT_LINES:
            break
    if not lines:
        return {"matches": [], "count": 0, "error": "", "lines_checked": 0}
    matches, error = sandbox.run_patterns(pattern, str(raw.get("exclude") or ""),
                                          bool(raw.get("ignore_case")), lines, timeout=30)
    if matches is None:
        return {"matches": [], "count": 0, "error": error, "lines_checked": len(lines)}
    out = [{"file": sites[i][0], "line": sites[i][1], "text": lines[i][:300]}
           for i in matches[:MAX_PROJECT_MATCHES]]
    return {"matches": out, "count": len(matches), "error": "", "lines_checked": len(lines),
            "truncated": len(lines) >= MAX_PROJECT_LINES}


# ------------------------------------------------------------------ change
@route("POST", "/api/rules", local=True)
def rule_create(request: Request) -> Dict[str, Any]:
    raw = _fields(request.json())
    try:
        report = rulebook.create(raw, request.state.storage())
    except rulebook.RuleError as exc:
        raise _error(exc)
    rule = _rule(str(raw.get("id")))
    return {**detail(rule, request.state.storage()), "warnings": report.get("warnings", [])}


@route("PUT", "/api/rules/<rule_id>", local=True)
def rule_update(request: Request) -> Dict[str, Any]:
    rule_id = request.params["rule_id"]
    _rule(rule_id)
    changes = _fields(request.json())
    changes.pop("id", None)
    enabled = changes.pop("enabled", None)
    try:
        report = rulebook.update(rule_id, changes, request.state.storage()) if changes else \
            {"warnings": []}
        if isinstance(enabled, bool):
            rulebook.set_enabled(rule_id, enabled)
    except rulebook.RuleError as exc:
        raise _error(exc)
    return {**detail(_rule(rule_id), request.state.storage()),
            "warnings": report.get("warnings", [])}


@route("DELETE", "/api/rules/<rule_id>", local=True, body="none")
def rule_delete(request: Request) -> Dict[str, Any]:
    try:
        rulebook.delete(request.params["rule_id"])
    except rulebook.RuleError as exc:
        raise _error(exc)
    return {"ok": True}


@route("POST", "/api/rules/<rule_id>/reset", local=True)
def rule_reset(request: Request) -> Dict[str, Any]:
    try:
        changed = rulebook.reset(request.params["rule_id"])
    except rulebook.RuleError as exc:
        raise _error(exc)
    return {"reset": changed, "rule": detail(_rule(request.params["rule_id"]),
                                             request.state.storage())}


@route("POST", "/api/rules/state", local=True)
def rules_state(request: Request) -> Dict[str, Any]:
    data = request.json()
    ids = need(data, "ids", list, required=True)
    enabled = need(data, "enabled", bool, required=True)
    if not all(isinstance(i, str) for i in ids):
        raise bad_request("ids must be a list of rule ids")
    try:
        changed = rulebook.set_enabled_many(ids, enabled)
    except rulebook.RuleError as exc:
        raise _error(exc)
    return {"changed": changed}


@route("POST", "/api/rules/<rule_id>/exclusions/remove", local=True)
def rule_exclusion_remove(request: Request) -> Dict[str, Any]:
    _rule(request.params["rule_id"])
    pattern = need(request.json(), "pattern", str, required=True)
    return {"removed": rulebook.remove_exclusion(request.params["rule_id"], pattern)}


@route("POST", "/api/rules/import", local=True)
def rules_import(request: Request) -> Dict[str, Any]:
    text = need(request.json(), "yaml", str, required=True)
    added, problems = rulebook.import_yaml(text, request.state.storage())
    return {"added": added, "problems": problems}
