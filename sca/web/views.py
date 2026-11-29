"""What the JSON API shows of a scan result: the summary, the findings, the app facts, the
API and key inventory and the scanned files.

The pure (non-Streamlit) logic of app.py, sca/ui/app_panel.py and sca/ui/decoded_panel.py,
reshaped for a client that renders the data itself. Nothing here contacts a service.

The local inventory can expose retained original values to its authenticated UI. Hosted
views and callers that do not request the local view retain masked values. Probe evidence
is always scrubbed, including when original values are shown in a dedicated key field.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ..cwe import MASVS_GROUPS, MOBILE_TOP10_2024, OWASP_2021, info as cwe_info, masvs_name, \
    mobile_name
from .. import keyrisk
from ..keychecks import normalize_check, summarize_checks
from ..flutter import APP_SUFFIXES
from ..flutter.context import APP_KINDS
from ..models import SEVERITIES, SEVERITY_RANK, ScanResult
from ..presentation import finding_focus, finding_text
from ..sourceview import LINE_WINDOW, line_window
from ..ui.i18n import AR
from ..walker import mask_secret, strip_bidi

CONTEXT_LINES = 8
MAX_LINE_CHARS = 1200          # context lines are cut here; the selected line gets a window
MAX_CONTENT_LINES = 2000       # lines returned by one /files/content request
MAX_CONTENT_LINE = LINE_WINDOW  # characters of one line in /files/content
GOOGLE_KEY = re.compile(r"AIza[0-9A-Za-z_-]{35}")
MIN_SCRUB = 8                  # key values at least this long are masked wherever they appear
STATUSES = ("open", "needs_review", "likely_false_positive", "dismissed")
LOCATION_KINDS = {"": "source", "decoded": "decoded", "recovered": "recovered",
                  "decompiled": "decompiled", "strings": "strings", "summary": "summary",
                  "placeholder": "placeholder", "decoded_literal": "decoded_literal"}
OWASP_IDS = {name: key for key, name in OWASP_2021.items()}


def tr(text: str, lang: str = "ar") -> str:
    """The Arabic text of the dashboard for an English text (English when there is none)."""
    return AR.get(text, text) if lang == "ar" else text


def pair(text: str) -> List[str]:
    return [text, AR.get(text, text)]


def message_ar(message: Any) -> str:
    """A progress message of the pipeline (sca.pipeline.Message) in Arabic: the template and
    the known words among its values are translated, like app.scan_text."""
    template = getattr(message, "template", None)
    if template is None:
        return AR.get(str(message), str(message))
    values = tuple((AR.get(v, v) if isinstance(v, str) else v) for v in message.args)
    try:
        return AR.get(template, template) % values if values else AR.get(template, template)
    except (TypeError, ValueError):
        return str(message)


# ------------------------------------------------------------------ target
PUBSPEC_LIMIT = 1_000_000


def android_module(folder: Path) -> bool:
    return (folder / "src" / "main" / "AndroidManifest.xml").is_file() and any(
        (folder / name).is_file() for name in ("build.gradle", "build.gradle.kts"))


def target_note(target: str) -> str:
    """The caption the dashboard shows under the path box (app.target_note), in English."""
    from ..flutter.pubspec import parse_pubspec
    try:
        path = Path(target).expanduser()
        if path.suffix.lower() == ".zip" and path.is_file():
            return "The scanner checks the ZIP contents to identify a source project or a split APK set."
        if path.suffix.lower() in APP_SUFFIXES and path.is_file():
            return "An app file: it is decoded and read, never installed or run."
        if not path.is_dir():
            return ""
        pubspec = path / "pubspec.yaml"
        if pubspec.is_file() and pubspec.stat().st_size <= PUBSPEC_LIMIT and parse_pubspec(
                pubspec.read_text(encoding="utf-8", errors="replace")).is_flutter:
            return "A Flutter project: the Flutter / Android checks run as well."
        modules = [path / "android" / "app", path] + [
            manifest.parents[2] for manifest in path.glob("*/src/main/AndroidManifest.xml")]
        if any(android_module(module) for module in modules):
            return "An Android project: the Flutter / Android checks run as well."
    except Exception:            # a caption is never worth an error
        pass
    return ""


def is_zip_data(data: bytes) -> bool:
    """sca.flutter.zipread.is_zip on bytes in memory (app.is_zip_data)."""
    from ..flutter import zipread
    return (data[:4] in (zipread.LOCAL_SIG, zipread.EOCD_SIG)
            or zipread.EOCD_SIG in data[-(zipread.EOCD_SIZE + zipread.MAX_COMMENT):])


# ------------------------------------------------------------------ summary
def apis_of(result: ScanResult) -> Optional[Dict[str, Any]]:
    apis = getattr(result, "visible_apis", None) or (result.app or {}).get("apis")
    return apis if isinstance(apis, dict) else None


def owasp_entry(owasp: str) -> Tuple[str, str]:
    key = OWASP_IDS.get(owasp)
    if key is None:
        return owasp or "OTHER", owasp or "Other"
    name = OWASP_2021[key]
    return key, name.split(" ", 1)[1] if name.startswith(key + ":") and " " in name else name


def summary(sid: str, result: ScanResult, *, lang: str = "en",
            options: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    open_findings = result.open_findings
    counts = result.counts()
    by_owasp: Counter = Counter(f.owasp for f in open_findings)
    owasp = []
    for name, count in by_owasp.most_common():
        key, label = owasp_entry(name)
        owasp.append({"id": key, "name": label, "full": name, "count": count})
    risks: Counter = Counter(getattr(f, "owasp_mobile", "") for f in open_findings)
    groups: Counter = Counter(getattr(f, "masvs", "") for f in open_findings)
    mobile = [{"id": risk, "name": mobile_name(risk, "en"), "name_ar": mobile_name(risk, "ar"),
               "count": risks[risk]} for risk in MOBILE_TOP10_2024 if risks[risk]]
    masvs = [{"id": group, "name": masvs_name(group, "en"), "name_ar": masvs_name(group, "ar"),
              "count": groups[group]} for group in MASVS_GROUPS if groups[group]]
    files: Dict[str, Dict[str, Any]] = {}
    for f in open_findings:
        entry = files.setdefault(f.file, {"file": f.file, "count": 0, "worst": f.severity})
        entry["count"] += 1
        if SEVERITY_RANK.get(f.severity, 0) > SEVERITY_RANK.get(entry["worst"], 0):
            entry["worst"] = f.severity
    top = sorted(files.values(), key=lambda e: (-e["count"], e["file"]))[:10]
    # every rule that reported something in this scan (all findings, open or not)
    fired: Dict[str, Dict[str, Any]] = {}
    for f in result.findings:
        for rule_id in f.rule_ids or [f.rule_id]:
            entry = fired.setdefault(rule_id, {"id": rule_id, "title": f.title, "count": 0,
                                               "open": 0, "worst": f.severity, "cwe": f.cwe,
                                               "engines": sorted(set(f.engines))})
            entry["count"] += 1
            entry["open"] += int(f.status == "open")
            if SEVERITY_RANK.get(f.severity, 0) > SEVERITY_RANK.get(entry["worst"], 0):
                entry["worst"] = f.severity
    rules_fired = sorted(fired.values(), key=lambda e: (-SEVERITY_RANK.get(e["worst"], 0),
                                                        -e["count"], e["id"]))
    app = result.app or {}
    is_app = app.get("kind") in APP_KINDS
    strict = (options or {}).get("strict")
    if strict is None:
        strict = result.status_count("needs_review") > 0
    steps = list(result.steps or [])
    return {
        "sid": sid, "scan_id": result.scan_id, "target": result.target,
        "target_name": _target_name(result),
        "started_at": result.started_at, "duration_seconds": round(result.duration_seconds, 2),
        "files_scanned": result.files_scanned, "lines_scanned": result.lines_scanned,
        "languages": dict(result.languages), "stack": result.stack or {},
        "score": result.score, "grade": result.grade, "counts": counts,
        "status": {s: result.status_count(s) for s in STATUSES},
        "tiers": {"confirmed": sum(1 for f in open_findings if f.tier == "confirmed"),
                  "probable": sum(1 for f in open_findings if f.tier != "confirmed")},
        "total": len(result.findings), "open": len(open_findings),
        "owasp": owasp, "mobile": mobile, "masvs": masvs, "top_files": top,
        "rules_fired": rules_fired,
        "engines_used": list(result.engines_used), "engine_notes": dict(result.engine_notes),
        "ai": result.ai or {},
        "steps": [str(step) for step in steps],
        "step_log": [{"kind": getattr(s, "kind", "step"), "text": str(s),
                      "text_ar": message_ar(s), "template": getattr(s, "template", str(s)),
                      "args": [a if isinstance(a, (int, float, str, bool)) or a is None
                               else str(a) for a in getattr(s, "args", ())]}
                     for s in steps],
        "is_app": is_app, "app_kind": app.get("kind", ""),
        "app_title": app_title(app) if app else None,
        "file_tab": "decoded" if is_app else "source",
        "has_app": bool(app), "has_inventory": apis_of(result) is not None,
        "has_previews": bool(result.decoded_files),
        "saved": result.scan_id is not None, "strict": bool(strict),
        "lang": (options or {}).get("lang", ""),
    }


def _target_name(result: ScanResult) -> str:
    app = result.app or {}
    name = str(app.get("name") or "")
    target = str(result.target or "")
    base = Path(target.replace("\\", "/")).name if target else ""
    return strip_bidi(base or name or target)


# ------------------------------------------------------------------ findings
def finding_row(result: ScanResult, index: int, lang: str = "en") -> Dict[str, Any]:
    f = result.findings[index]
    data = f.to_dict()
    kb = cwe_info(f.cwe, lang)
    file = result.decoded_files.get(f.file)
    data.update(n=index, kb_name=kb["name"] if kb["name"] != f.cwe else "",
                focus=finding_focus(result, f),
                location_kind=LOCATION_KINDS.get(getattr(file, "origin", ""), "source")
                if file is not None else "unavailable",
                previewable=can_preview(result, f.file, f.line))
    return data


def can_preview(result: ScanResult, path: str, line: Any, local_view: bool = False) -> bool:
    file = result.decoded_files.get(path)
    if file is None or not isinstance(line, int) or line < 1:
        return False
    if local_view and getattr(file, "original", None) is not None:
        return line <= file.source_line_count
    return line <= len(file.lines)


def explanation(f: Any, lang: str) -> Dict[str, str]:
    """The "Why it matters" / "How to fix" texts of the Findings tab (app.py), with its
    special cases for Google Maps client keys, Firebase values and unmatched advisories."""
    from ..flutter.checks import FIREBASE_NOTE, MAPS_CLIENT_FIX, MAPS_CLIENT_NOTE
    kb = cwe_info(f.cwe, lang)
    description = kb["description"] or f.description
    fix = kb["fix"] or f.fix
    extra = ""
    if MAPS_CLIENT_NOTE in f.description:
        description, fix = tr(MAPS_CLIENT_NOTE, lang), tr(MAPS_CLIENT_FIX, lang)
    elif FIREBASE_NOTE in f.description:
        description = tr("This value appears in Firebase client configuration. The file scan "
                         "cannot establish access to project data.", lang)
        fix = tr("Review the allowed apps and APIs in Google Cloud and verify the project's "
                 "Firebase Security Rules.", lang)
    elif f.rule_id == "FLUTTER-PUB-001" and f.title.startswith("Possibly vulnerable dependency:"):
        description = tr("The package was found, but its version could not be matched to the "
                         "affected versions in the advisory.", lang)
        fix = tr("Check the resolved dependency version against the advisory before "
                 "classifying this as a vulnerability.", lang)
    elif f.description and f.description != kb["description"] and kb["description"] \
            and lang == "en":
        extra = f.description
    return {"why": description or "", "fix": fix or "", "finding_description": extra}


def finding_detail(result: ScanResult, index: int, *, lang: str = "en",
                   local_view: bool = False) -> Dict[str, Any]:
    f = result.findings[index]
    data = finding_row(result, index, lang)
    kb = cwe_info(f.cwe, lang)
    data["cwe_info"] = {"name": kb["name"], "owasp": kb["owasp"],
                        "description": kb["description"], "fix": kb["fix"],
                        "references": [kb["url"]] if kb["url"] else [],
                        "owasp_mobile": kb.get("owasp_mobile", ""),
                        "owasp_mobile_name": kb.get("owasp_mobile_name", ""),
                        "masvs": kb.get("masvs", ""), "masvs_name": kb.get("masvs_name", "")}
    data["explanation"] = explanation(f, lang)
    data["text"] = finding_text(result, f)
    data["credential"] = credential_label(result, f)
    data["code"] = code_excerpt(result, f.file, f.line, end_line=f.end_line,
                                column=getattr(f, "column", 0),
                                end_column=getattr(f, "end_column", 0),
                                focus=data.get("focus") or "", local_view=local_view)
    data["member"] = (result.app or {}).get("apk_file_members", {}).get(f.file, "")
    return data


def credential_label(result: ScanResult, f: Any) -> str:
    from ..flutter.checks import MAPS_CLIENT_NOTE
    if MAPS_CLIENT_NOTE in (f.description or ""):
        return "Google Maps Android client key"
    try:
        from ..cwe import canonical
        from ..engines.rules_engine import get_rule
        from ..engines.secrets import KNOWN_FORMATS
        from ..flutter.inventory import FILE_LEVEL_RULES, KEY_CWES
    except ImportError:          # pragma: no cover
        return ""
    if f.rule_id in FILE_LEVEL_RULES or canonical(f.cwe) not in KEY_CWES:
        return ""
    names = {rule_id: title for rule_id, title, *_ in KNOWN_FORMATS}
    if f.rule_id in names:
        return names[f.rule_id]
    if f.rule_id == "SECRET-HARDCODED-001":
        return "Hard-coded credential"
    rule = get_rule(f.rule_id)
    return rule.title if rule else "Credential"


def _lines_of(result: ScanResult, path: str, local_view: bool
              ) -> Tuple[Optional[Sequence[str]], str]:
    """The lines of a scanned file: the verified original on disk when the server is local
    (decoded.OriginalSource checks the digest), else the snapshot kept by the scan."""
    file = result.decoded_files.get(path)
    if file is None:
        return None, "unavailable"
    original = getattr(file, "original", None) if local_view else None
    if original is not None:
        lines = original.read_lines()
        if lines is not None:
            return lines, "original"
    return file.lines, "snapshot"


def code_excerpt(result: ScanResult, path: str, line: int, *, end_line: int = 0,
                 column: int = 0, end_column: int = 0, focus: str = "",
                 local_view: bool = False) -> Optional[Dict[str, Any]]:
    """±8 lines around a location; the selected line is windowed around its focus."""
    lines, source = _lines_of(result, path, local_view)
    if lines is None or not isinstance(line, int) or not 1 <= line <= len(lines):
        return None
    first, last = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
    view = line_window(lines[line - 1], focus=focus, column=column, end_column=end_column)
    out = []
    for number in range(first, last + 1):
        text = strip_bidi(lines[number - 1])
        if number == line:
            text = strip_bidi(view.text)
        elif len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + "…"
        out.append(text)
    jump = column or (lines[line - 1].find(focus) + 1 if focus else 0)
    excerpt = {"file": path, "start": first, "lines": out,
               "highlight": [line, max(line, min(end_line or line, last))],
               "column": [column, end_column] if column else ([jump, jump + len(focus)]
                                                            if focus and jump > 0 else None),
               "source": source}
    if not view.complete:
        excerpt["window"] = {"first": view.first, "last": view.last, "total": view.total}
    file = result.decoded_files.get(path)
    if file is not None:
        excerpt["origin"] = LOCATION_KINDS.get(file.origin, file.origin)
        if file.derivation:
            excerpt["derivation"] = dict(file.derivation)
    return excerpt


# ------------------------------------------------------------------ files
def file_list(result: ScanResult) -> List[Dict[str, Any]]:
    counts = Counter(f.file for f in result.findings)
    members = (result.app or {}).get("apk_file_members", {})
    out = []
    for path, file in sorted(result.decoded_files.items()):
        item = {"path": path, "language": file.language,
                "lines": file.source_line_count or len(file.lines),
                "available": len(file.lines),
                "origin": LOCATION_KINDS.get(file.origin, file.origin),
                "findings": counts.get(path, 0), "member": members.get(path, ""),
                "original": getattr(file, "original", None) is not None}
        if file.derivation:
            item["derivation"] = dict(file.derivation)
        out.append(item)
    return out


def file_content(result: ScanResult, path: str, start: int, end: int, *,
                 local_view: bool = False) -> Optional[Dict[str, Any]]:
    lines, source = _lines_of(result, path, local_view)
    if lines is None:
        return None
    file = result.decoded_files[path]
    total = len(lines) if source == "original" else max(file.source_line_count, len(lines))
    start = max(1, start)
    end = min(max(start, end), start + MAX_CONTENT_LINES - 1, len(lines))
    chunk, long_lines = [], []
    for number in range(start, end + 1):
        text = strip_bidi(lines[number - 1])
        if len(text) > MAX_CONTENT_LINE:
            long_lines.append({"line": number, "length": len(text)})
            text = text[:MAX_CONTENT_LINE]
        chunk.append(text)
    return {"path": path, "start": start, "end": start + len(chunk) - 1, "lines": chunk,
            "total": total, "available": len(lines), "language": file.language,
            "origin": LOCATION_KINDS.get(file.origin, file.origin), "source": source,
            "long_lines": long_lines,
            "member": (result.app or {}).get("apk_file_members", {}).get(path, ""),
            "derivation": dict(file.derivation) if file.derivation else None}


def full_file(result: ScanResult, path: str, local_view: bool = False) -> Optional[str]:
    lines, _ = _lines_of(result, path, local_view)
    return None if lines is None else "\n".join(lines)


# ------------------------------------------------------------------ the app panel
PROJECT_KINDS = ("flutter-project", "android-project")
KINDS = {"apk": "Android app (APK)", "aab": "Android App Bundle (AAB)",
         "apks": "Set of APK files (APKS, XAPK, APKM)", "flutter-project": "Flutter project",
         "android-project": "Android project"}
COMPONENTS = {"activity": "Activity", "activity-alias": "Activity alias", "service": "Service",
              "receiver": "Broadcast receiver", "provider": "Content provider"}
FOUND_IN = {"kernel": "Dart kernel (debug build)", "snapshot": "Dart snapshot (libapp.so)",
            "notices": "License notices (NOTICES.Z)", "plugin": "Plugin registration (DEX)"}
DEPENDENCIES = {"direct main": "Direct", "direct dev": "Development only",
                "direct overridden": "Overridden", "transitive": "Indirect"}
FLUTTER_ONLY = ("build_mode", "dependency_issues", "packages", "plugins", "dart_sdk",
                "dart_version", "engine_revision", "snapshot_hash", "snapshot_features",
                "obfuscated", "obfuscation_note", "debug_symbols", "dart_sources")
MAX_ROWS = 300


def app_title(facts: Mapping[str, Any]) -> List[str]:
    if facts.get("kind") in PROJECT_KINDS:
        name = facts.get("name") or facts.get("package") or "-"
        label = "Flutter project: %s" if facts.get("flutter") else "Android project: %s"
    else:
        name = facts.get("package") or facts.get("name") or "-"
        label = "Flutter app: %s" if facts.get("flutter") else "Android app: %s"
    name = strip_bidi(str(name))
    return [label % name, AR.get(label, label) % name]


def _row(label: Any, value: Any, level: str = "info", *, translate: bool = False
         ) -> Dict[str, Any]:
    text = strip_bidi(str(value))
    row: Dict[str, Any] = {"label": pair(label) if isinstance(label, str) and label in AR
                           else (label if isinstance(label, list) else strip_bidi(str(label))),
                           "value": text, "level": level}
    if translate and text in AR:
        row["value_ar"] = AR[text]
    return row


def _yes_no(value: Any) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def _sdk(level: Any) -> str:
    return str(level) if isinstance(level, int) else "-"


def _short_list(items: Any, limit: int = 10) -> str:
    values = [str(item) for item in items or []]
    return ", ".join(values[:limit]) + (", ..." if len(values) > limit else "")


def _flag_level(key: str, value: str) -> str:
    text = value.lower()
    if key == "debuggable":
        return "bad" if text.startswith("yes") else "ok"
    if key == "cleartext":
        if text.startswith("allowed for some"):
            return "warn"
        return "bad" if text.startswith("allowed") or text.startswith("yes") else "ok"
    if key == "allow_backup":
        return "warn" if text.startswith("yes") or text.startswith("allowed") else "ok"
    return "info"


def app_view(result: ScanResult) -> Dict[str, Any]:
    facts = dict(result.app or {})
    if not facts:
        return {"present": False, "facts": {}, "sections": [], "title": None}
    flutter = facts.get("flutter") is not False
    if not flutter:
        facts = {k: v for k, v in facts.items() if k not in FLUTTER_ONLY}
    is_app = facts.get("kind") not in PROJECT_KINDS
    sections: List[Dict[str, Any]] = []

    identity = [_row("Package", facts.get("package") or "-")]
    name, code = str(facts.get("version_name") or ""), str(facts.get("version_code") or "")
    identity.append(_row("Version", "%s (%s)" % (name, code) if name and code
                         else name or code or "-"))
    if not is_app:
        identity.append(_row("Platforms", ", ".join(map(str, facts.get("platforms") or [])) or "-"))
    elif flutter:
        identity.append(_row("Build mode", str(facts.get("build_mode") or "unknown"),
                             "warn" if facts.get("build_mode") == "debug" else "info",
                             translate=True))
    identity.append(_row("Min / target SDK", "%s / %s" % (_sdk(facts.get("min_sdk")),
                                                         _sdk(facts.get("target_sdk")))))
    kind = str(facts.get("kind") or "")
    identity.append(_row("Type", KINDS.get(kind, kind), translate=True))

    def add(rows: List[Dict[str, Any]], label: str, value: Any, level: str = "info",
            translate: bool = False) -> None:
        if value not in (None, "", [], {}):
            rows.append(_row(label, value, level, translate=translate))

    add(identity, "Name", facts.get("name"))
    size = facts.get("size_bytes")
    if isinstance(size, int):
        add(identity, "Size", "%.1f MB" % (size / 1_000_000) if size >= 1_000_000
            else "%d KB" % max(1, round(size / 1000)))
    add(identity, "SHA-256", facts.get("sha256"))
    if "flutter" in facts:
        add(identity, "Uses Flutter", _yes_no(facts.get("flutter")), translate=True)
    add(identity, "Compile SDK", facts.get("compile_sdk"))
    add(identity, "Dart SDK constraint", facts.get("dart_sdk"))
    add(identity, "Debug manifests (not checked)", _short_list(facts.get("debug_manifests")))
    add(identity, "ABIs", _short_list(facts.get("abis")))
    add(identity, "Dart version", facts.get("dart_version"))
    add(identity, "Flutter engine revision", facts.get("engine_revision"))
    add(identity, "Snapshot hash", facts.get("snapshot_hash"))
    add(identity, "Snapshot features", facts.get("snapshot_features"))
    if "obfuscated" in facts:
        note = str(facts.get("obfuscation_note") or "")
        add(identity, "Dart code obfuscated", _yes_no(facts.get("obfuscated"))
            + (" - %s" % note if note else ""), "info" if facts.get("obfuscated") else "warn")
    if "debug_symbols" in facts:
        add(identity, "Debug symbols in libapp.so", _yes_no(facts.get("debug_symbols")),
            "warn" if facts.get("debug_symbols") else "ok", translate=True)
    sources = facts.get("dart_sources")
    if isinstance(sources, Mapping) and facts.get("flutter"):
        files = sources.get("files") or []
        add(identity, "Dart source files recovered", "%s%s" % (
            sources.get("recovered", 0), " (%s)" % _short_list(files, 5) if files else ""),
            "warn" if sources.get("recovered") else "info")
    dex = facts.get("dex")
    if isinstance(dex, Mapping):
        add(identity, "DEX files, classes, strings", "%s, %s, %s" % (
            dex.get("files", 0), dex.get("classes", 0), dex.get("strings", 0)))
    add(identity, "Plugins", _short_list(facts.get("plugins")))
    flags = facts.get("flags")
    if isinstance(flags, Mapping):
        for key, label in (("debuggable", "Debuggable"), ("allow_backup", "Backup allowed"),
                           ("cleartext", "Cleartext HTTP"),
                           ("network_security_config", "Network security config")):
            if flags.get(key):
                add(identity, label, str(flags[key]), _flag_level(key, str(flags[key])))
    if "dependency_issues" in facts:
        add(identity, "Dependency issues", facts.get("dependency_issues"),
            "warn" if facts.get("dependency_issues") else "ok")
    tools = facts.get("tools")
    if isinstance(tools, Mapping):
        for tool, note in tools.items():
            add(identity, str(tool), note)
    for key, label in (("min_sdk_note", "Min SDK set in Gradle"),
                       ("target_sdk_note", "Target SDK set in Gradle")):
        if facts.get(key):
            add(identity, label, str(facts[key]))
    sections.append({"id": "identity", "title": pair("About the app"), "rows": identity})

    members = [m for m in facts.get("apk_members") or [] if isinstance(m, Mapping)]
    if members:
        roles = {"base": "Base APK", "split": "Split APK", "alternative": "Alternative APK"}
        states = {"read": "Read", "partial": "Partially read", "skipped": "Skipped"}
        sections.append({"id": "members", "title": pair("APK files in this scan"), "rows": [
            _row(str(m.get("name", "")), " · ".join(filter(None, (
                roles.get(str(m.get("role")), "unknown"), states.get(str(m.get("status")), "unknown"),
                str(m.get("reason") or "")))),
                {"read": "ok", "partial": "warn", "skipped": "bad"}.get(str(m.get("status")), "info"))
            for m in members]})

    coverage_rows = []
    for key, label in (("native_string_coverage", "Native library string coverage"),
                       ("encoded_literal_coverage", "Base64 literal coverage"),
                       ("complex_resources", "Complex Android resources")):
        if facts.get(key):
            coverage_rows.append(_row(label, json.dumps(facts[key], ensure_ascii=False,
                                                        default=str)))
    long_lines = (facts.get("analysis_coverage") or {}).get("pattern_long_lines")
    if long_lines:
        coverage_rows.append(_row("Long lines over the pattern limit", long_lines, "warn"))
    java = facts.get("java_decompilation") or {}
    if java:
        coverage_rows.append(_row("JADX", "loaded %d files (limits: %d files, %d seconds)" % (
            java.get("loaded_files", 0), java.get("file_limit", 0),
            java.get("time_limit_seconds", 0))))
    if coverage_rows:
        sections.append({"id": "coverage", "title": pair("Extraction coverage"),
                         "rows": coverage_rows})

    permissions = [p for p in facts.get("permissions") or [] if isinstance(p, Mapping)]
    dangerous = sum(1 for p in permissions if p.get("dangerous"))
    sections.append({"id": "permissions",
                     "title": [("Permissions (%d, %d dangerous)" % (len(permissions), dangerous)),
                               AR.get("Permissions (%d, %d dangerous)",
                                      "Permissions (%d, %d dangerous)")
                               % (len(permissions), dangerous)],
                     "rows": [_row(str(p.get("name", "")),
                                   "dangerous" if p.get("dangerous") else "normal",
                                   "warn" if p.get("dangerous") else "info")
                              for p in sorted(permissions, key=lambda p: (
                                  not p.get("dangerous"), str(p.get("name", ""))))][:MAX_ROWS]})

    signing = facts.get("signing")
    if isinstance(signing, Mapping):
        verified = signing.get("verified")
        rows = [_row("Signature schemes", ", ".join(map(str, signing.get("schemes") or []))
                     or "none (not signed)", "info" if signing.get("schemes") else "bad"),
                _row("Verified by apksigner", "not checked (apksigner did not run)"
                     if verified is None else _yes_no(verified),
                     "warn" if verified is None else ("ok" if verified else "bad"))]
        for c in [c for c in signing.get("certificates") or [] if isinstance(c, Mapping)]:
            rows += [_row("Subject", c.get("subject", "")), _row("Issuer", c.get("issuer", "")),
                     _row("Valid", "%s - %s" % (c.get("valid_from", ""), c.get("valid_to", ""))),
                     _row("Key", c.get("key", "")),
                     _row("Signature algorithm", c.get("signature_algorithm", "")),
                     _row("Android debug certificate", _yes_no(c.get("debug")),
                          "bad" if c.get("debug") else "ok", translate=True),
                     _row("SHA-256", c.get("sha256", ""))]
        sections.append({"id": "signing", "title": pair("Signing"), "rows": rows})

    components = [c for c in facts.get("components") or [] if isinstance(c, Mapping)]
    exported = sum(1 for c in components if c.get("exported"))
    rows = []
    for c in sorted(components, key=lambda c: not c.get("exported")):
        parts = [COMPONENTS.get(str(c.get("type")), str(c.get("type", "")))]
        if c.get("exported"):
            parts.append("exported")
        if c.get("permission"):
            parts.append("permission: %s" % c.get("permission"))
        if c.get("launcher"):
            parts.append("launcher")
        rows.append(_row(str(c.get("name", "")), " · ".join(parts),
                         "warn" if c.get("exported") and not c.get("permission")
                         and not c.get("launcher") else "info"))
    sections.append({"id": "components",
                     "title": ["Components (%d, %d exported)" % (len(components), exported),
                               AR.get("Components (%d, %d exported)",
                                      "Components (%d, %d exported)") % (len(components), exported)],
                     "rows": rows[:MAX_ROWS]})
    links = [(str(link), str(c.get("name", ""))) for c in components
             for link in c.get("deep_links") or []]
    sections.append({"id": "deep_links",
                     "title": ["Deep links (%d)" % len(links),
                               AR.get("Deep links (%d)", "Deep links (%d)") % len(links)],
                     "rows": [_row(link, name) for link, name in links][:MAX_ROWS]})

    if flutter:
        packages = [p for p in facts.get("packages") or [] if isinstance(p, Mapping)]
        rows = []
        for p in packages:
            where = (FOUND_IN.get(str(p.get("found_in")), str(p.get("found_in", ""))) if is_app
                     else DEPENDENCIES.get(str(p.get("dependency")), str(p.get("dependency", ""))))
            rows.append(_row(str(p.get("name", "")), " · ".join(filter(None, (
                str(p.get("version") or "unknown"), where)))))
        sections.append({"id": "packages",
                         "title": ["Dart packages (%d)" % len(packages),
                                   AR.get("Dart packages (%d)", "Dart packages (%d)") % len(packages)],
                         "rows": rows[:MAX_ROWS]})
    if not isinstance(facts.get("apis"), Mapping):        # a scan saved by an older version
        endpoints = [e for e in facts.get("endpoints") or [] if isinstance(e, Mapping)]
        template = "Server addresses in the code (%d, %d without TLS)"
        numbers = (len(endpoints), sum(1 for e in endpoints if e.get("cleartext")))
        sections.append({"id": "endpoints",
                         "title": [template % numbers, AR.get(template, template) % numbers],
                         "rows": [_row(str(e.get("url", "")), str(e.get("file", "")),
                                       "bad" if e.get("cleartext") else "info")
                                  for e in sorted(endpoints, key=lambda e: not e.get("cleartext"))]
                         [:MAX_ROWS]})
    warnings = [str(w) for w in facts.get("warnings") or []]
    if warnings:
        sections.append({"id": "warnings",
                         "title": ["Decoder warnings (%d)" % len(warnings),
                                   AR.get("Decoder warnings (%d)", "Decoder warnings (%d)")
                                   % len(warnings)],
                         "rows": [_row("Warning", w, "warn") for w in warnings[:50]]})
    facts.pop("apis", None)                 # served by /inventory, with the keys masked
    return {"present": True, "title": app_title(result.app), "facts": strip_values(facts),
            "sections": sections}


def strip_values(value: Any, depth: int = 0) -> Any:
    """Facts of a scanned app without the Unicode controls that reorder text on screen."""
    if depth > 30:
        return value
    if isinstance(value, str):
        return strip_bidi(value)
    if isinstance(value, dict):
        return {k: strip_values(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [strip_values(v, depth + 1) for v in value]
    return value


# ------------------------------------------------------------------ the key inventory
def key_provider(value: str) -> Optional[str]:
    """Which checker can test this value: "google", "github", "gitlab", "slack" or None."""
    if not value or "*" in value:          # a masked value cannot be tested
        return None
    if GOOGLE_KEY.fullmatch(value):
        return "google"
    from .. import token_check
    return token_check.detect_provider(value)


def inventory_keys(result: ScanResult) -> List[Dict[str, Any]]:
    """The keys of the inventory with their ids and, kept on the server only, their values:
    [{"id": "k1", "item": <inventory entry>, "value": <raw value or "">}]."""
    visible = getattr(result, "visible_apis", None)
    raw_source = isinstance(visible, dict) and bool(visible.get("values_visible"))
    apis = apis_of(result) or {}
    out = []
    for index, item in enumerate([k for k in apis.get("keys") or [] if isinstance(k, dict)]):
        value = str(item.get("value") or "") if raw_source else ""
        out.append({"id": "k%d" % (index + 1), "item": item, "value": value})
    return out


def firebase_project_keys(apis: Mapping[str, Any]) -> List[str]:
    facts = apis.get("firebase") if isinstance(apis.get("firebase"), Mapping) else {}
    values = facts.get("api_keys") or []
    return [str(v) for v in ([values] if isinstance(values, str) else values)]


def key_tests(value: str, item: Mapping[str, Any], firebase_keys: Sequence[str]) -> List[str]:
    provider = key_provider(value)
    if provider is None:
        return []
    if provider == "google":
        tests = ["google"]
        if value in firebase_keys or item.get("advice") == "firebase":
            tests.append("firebase")
        return tests
    return ["token"]


def scrub(value: Any, secrets_list: Sequence[str], depth: int = 0) -> Any:
    """A copy of the value with every key value replaced by its masked form."""
    if depth > 40:
        return value
    if isinstance(value, str):
        for secret in secrets_list:
            if secret in value:
                value = value.replace(secret, mask_secret(secret))
        return value
    if isinstance(value, dict):
        return {k: scrub(v, secrets_list, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, secrets_list, depth + 1) for v in value]
    return value


def secret_values(result: ScanResult) -> List[str]:
    values = {k["value"] for k in inventory_keys(result) if len(k["value"]) >= MIN_SCRUB}
    return sorted(values, key=len, reverse=True)


def alert_texts(alert: Mapping[str, Any]) -> Tuple[str, str]:
    from ..flutter.inventory import ALERTS
    code = str(alert.get("code", ""))
    args = alert.get("args") if isinstance(alert.get("args"), list) else []
    template = ALERTS.get(code)
    if template is None or template.count("%s") != len(args):
        text = str(alert.get("text", ""))
        return text, AR.get(text, text)
    english = template % tuple(str(a) for a in args)
    arabic = AR.get(template, template) % tuple(
        AR.get(str(a), str(a)) if code == "key" and i == 0 else str(a)
        for i, a in enumerate(args))
    return english, arabic


def inventory_view(result: ScanResult, local_view: bool = False) -> Optional[Dict[str, Any]]:
    """Retained originals throughout the local inventory; masked hosted/default views.

    HTTP probe evidence remains redacted independently of the original source values.
    """
    apis = apis_of(result)
    if apis is None:
        return None
    from .. import firebase_check
    secrets_list = secret_values(result)
    reveal_originals = bool(local_view and apis.get("values_visible"))
    firebase_keys = firebase_project_keys(apis)
    is_app = (result.app or {}).get("kind") in APP_KINDS or bool(apis.get("is_app"))
    inventory_entries = inventory_keys(result)
    inventory_items = [entry["item"] for entry in inventory_entries]
    keys = []
    for entry in inventory_entries:
        item, value = entry["item"], entry["value"]
        shown = str(item.get("value") or "")
        locations = [{"file": str(loc.get("file", "")), "line": loc.get("line")}
                     for loc in item.get("locations") or [] if isinstance(loc, Mapping)]
        tests = key_tests(value, item, firebase_keys)
        key = {k: v for k, v in item.items() if k not in ("value", "locations")}
        ref = keyrisk.key_ref(item)
        check = normalize_check(keyrisk.lookup_check(item, result.key_checks, inventory_items)) \
            if isinstance(result.key_checks, dict) else None
        assessment = keyrisk.assess(item, check, is_app=is_app, value=value)
        if check and check.get("status") != assessment["status"]:
            check = {**check, "status": assessment["status"], "assessment": assessment}
        key.update(id=entry["id"], kind=str(item.get("type", "")),
                   provider=key_provider(value) or assessment["provider"],
                   masked=mask_secret(value) if value else shown,
                   files=sorted({loc["file"] for loc in locations if loc["file"]}),
                   locations=locations, testable=bool(value) and not item.get("dismissed"),
                   live_testable=(bool(tests) or assessment["testable"]) and not (assessment.get("public_sdk") or assessment.get("public_fixture")), tests=tests,
                   dismissed=bool(item.get("dismissed")), ref=ref,
                   rules=detecting_rules(result, item, locations),
                   assessment=assessment, check=check,
                   advice_text_ar=AR.get(str(item.get("advice_text") or ""), ""))
        key = scrub(key, secrets_list)
        key["value_available"] = bool(local_view and value)
        if key["value_available"]:
            key["value"] = value
        keys.append(key)
    try:
        targets = firebase_check.discover_targets(apis)
    except Exception:            # noqa: BLE001 - discovery is a convenience
        targets = []
    checks = result.key_checks if isinstance(result.key_checks, dict) else {}
    resources = []
    for target in targets:
        check = normalize_check(checks.get(keyrisk.resource_ref({"operation": target.get("kind"),
                                                                 "endpoint": target.get("endpoint")})))
        if check is None and target.get("kind") == "storage_list":
            check = normalize_check(checks.get(keyrisk.resource_ref(
                {"operation": "storage_list_pages", "endpoint": target.get("endpoint")})))
        assessment = keyrisk.assess_resource(check.get("details") or {}) if check else \
            keyrisk.assess_resource({"outcome": "not_tested", "operation": target.get("kind")})
        resources.append({**target, "service": "Firebase", "provider": "firebase",
                          "resource": keyrisk.RESOURCE_KIND.get(
                              str(target.get("kind") or ""),
                              ("Firebase resource", "مورد Firebase"))[0],
                          "testable": True, "assessment": assessment, "check": check})
    view = {k: v if reveal_originals else scrub(v, secrets_list)
            for k, v in apis.items() if k not in ("keys", "firebase")}
    view["keys"] = keys
    view["resources"] = scrub(resources, secrets_list)
    view["check_summary"] = summarize_checks(checks.values())
    alerts = []
    for alert in view.get("alerts") or []:
        if isinstance(alert, dict):
            english, arabic = alert_texts(alert)
            alerts.append({**alert, "text": english, "text_ar": arabic})
    view["alerts"] = alerts
    view["firebase"] = {"project": (apis.get("firebase") or {}) if reveal_originals else scrub(apis.get("firebase") or {}, secrets_list),
                        "targets": scrub(targets, secrets_list)}
    warnings = []
    coverage = apis.get("coverage") or {}
    if isinstance(coverage, Mapping) and coverage.get("context_lines_skipped"):
        warnings.append("%d long code lines were checked for literal URLs, but their API call "
                        "expressions could not be fully analyzed." % coverage["context_lines_skipped"])
    truncated = apis.get("truncated")
    if isinstance(truncated, Mapping) and truncated:
        warnings.append("Lists were cut to keep the report small: %s." % ", ".join(
            "%s +%s" % item for item in truncated.items()))
    view["warnings"] = warnings
    view["values_visible"] = bool(local_view and apis.get("values_visible"))
    view["key_values_masked"] = not any(key["value_available"] for key in keys)
    return strip_values(view)


def detecting_rules(result: ScanResult, item: Mapping[str, Any],
                    locations: Sequence[Mapping[str, Any]]) -> List[str]:
    """Every rule that reported this key: the inventory's rule and the rules of the findings
    at the key's places (the secrets engine, imported and built-in rules can agree)."""
    places = {(str(loc.get("file", "")), loc.get("line")) for loc in locations}
    rules: List[str] = []
    first = str(item.get("rule_id") or "")
    if first:
        rules.append(first)
    from ..cwe import canonical
    from ..flutter.inventory import KEY_CWES
    for finding in result.findings:
        if (finding.file, finding.line) in places and canonical(finding.cwe) in KEY_CWES:
            for rule_id in finding.rule_ids or [finding.rule_id]:
                if rule_id and rule_id not in rules:
                    rules.append(rule_id)
    return rules[:12]


def key_by_id(result: ScanResult, key_id: str) -> Optional[Dict[str, Any]]:
    return next((k for k in inventory_keys(result) if k["id"] == key_id), None)


def redact(value: Any, raw_values: Iterable[str]) -> Any:
    """Evidence of a key check without the key itself (the modules redact the response
    bodies already; this also covers any other field)."""
    values = sorted({v for v in raw_values if v}, key=len, reverse=True)
    return scrub(value, values) if values else value


def severities() -> List[str]:
    return list(SEVERITIES)
