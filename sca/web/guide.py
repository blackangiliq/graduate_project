"""The Guide tab, the introduction facts and the samples, without Streamlit.

The pure parts of sca/ui/guide_tab.py and sca/ui/intro.py: the guide pages are written as
Markdown (tables included) from the same texts and tables of the code, so the web guide
cannot drift from the tool. Images are referenced as /api/images/<name> (served without the
token, see server.py).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import __version__
from ..ui import texts

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "docs" / "images"
LABS = ROOT / "infected_project"
SAMPLE = ROOT / "samples" / "vulnerable_app"
FLUTTER_SAMPLE = ROOT / "samples" / "flutter_vulnerable_app"
DEMO_APK = ROOT / "data" / "demo" / "secure-code-analyzer-demo.apk"
IMAGE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
IMAGE_TYPES = {".png": "image/png", ".svg": "image/svg+xml", ".jpg": "image/jpeg",
               ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}
IMAGE_LINE = re.compile(r"^(\s*)!\[([^\]]*)\]\(([^)\s]+)\)(\s*)$")
MOBILE_RULES = ("DART-", "FLUTTER-")
NAMES = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript",
         "php": "PHP", "java": "Java", "kotlin": "Kotlin", "dart": "Dart"}

# sca/ui/guide_tab.py DOCUMENTS: (path, Arabic name, English name)
DOCUMENTS = [
    ("docs/VALIDATION_2026_11_27.md", "التحقق والمقارنة المستقلة للتطبيقات", "Independent application validation"),
    ("docs/UPSTREAM_RULES_2026_11_27.md", "مصادر القواعد وتوسعتها", "Upstream rule sources and expansion"),
    ("docs/DYNAMIC_ANALYSIS.md", "التحليل أثناء التشغيل وإعداد Windows", "Runtime analysis and Windows setup"),
    ("docs/EXTERNAL_ENGINES.md", "التحقق بمحركات خارجية", "External engine validation"),
    ("docs/GUIDE_AR.md", "الدليل الكامل بالعربية", "Complete guide (Arabic)"),
    ("docs/SUPERVISOR_AR.md", "وثيقة المشرف", "Supervisor document (Arabic)"),
    ("docs/DIAGRAMS_AR.md", "شرح المخططات مع مثال رقمي", "Diagrams walk-through (Arabic)"),
    ("docs/DIAGRAMS.md", "شرح المخططات بالإنجليزية", "Diagrams explained (English)"),
    ("docs/RULES.md", "دليل القواعد (عربي وإنجليزي)", "Rules guide (English and Arabic)"),
    ("evaluation/owasp_benchmark.md", "نتائج OWASP Benchmark لكل فئة",
     "OWASP Benchmark results per category"),
    ("evaluation/results.md", "نتائج التقييم على العيّنات", "Evaluation on the samples"),
    ("README.md", "ملف README بالإنجليزية", "README (English)"),
    ("docs/ARCHITECTURE.md", "المعمارية بالإنجليزية", "Architecture (English)"),
    ("docs/THESIS_OUTLINE_AR.md", "هيكل بحث التخرج", "Thesis outline (Arabic)"),
    ("docs/FLUTTER_AR.md", "تحليل Flutter و APK بالعربية", "Flutter and APK analysis (Arabic)"),
    ("docs/FLUTTER.md", "تحليل Flutter و APK بالإنجليزية", "Flutter and APK analysis (English)"),
    ("docs/GOOGLE_KEY_VERIFICATION.md", "التحقق من مفاتيح Google", "Google key verification"),
    ("docs/FIREBASE_ACCESS_CHECK.md", "فحص حماية Firebase", "Firebase access check"),
    ("docs/WEB_API.md", "واجهة JSON للواجهة الجديدة", "Web interface JSON API"),
]
PAGES: List[Tuple[str, str, str]] = [
    ("quick-start", "Quick start", "البدء السريع"),
    ("settings", "Every setting", "كل الإعدادات"),
    ("rules", "Writing rules", "كتابة القواعد"),
    ("flutter", "Flutter and APK", "Flutter و APK"),
    ("diagrams", "Diagrams", "المخططات"),
    ("cli", "Command line", "سطر الأوامر"),
    ("references", "References and limits", "المراجع والحدود"),
]


# ------------------------------------------------------------------ introduction facts
def labs() -> List[Dict[str, Any]]:
    """The training labs of infected_project listed in labs.json (downloaded or not)."""
    listed: List[Dict[str, Any]] = []
    try:
        data = json.loads((LABS / "labs.json").read_text(encoding="utf-8"))
        listed = [d for d in data if isinstance(d, dict) and d.get("name")] if isinstance(
            data, list) else []
    except (OSError, ValueError):
        pass
    folders = sorted(p.name for p in LABS.iterdir() if p.is_dir() and not p.name.startswith(".")
                     and p.name not in ("reports", "__pycache__")) if LABS.is_dir() else []
    out = []
    for item in listed:
        name = str(item["name"])
        out.append({"id": name.lower(), "name": name, "path": str(LABS / name),
                    "present": name in folders,
                    "language": str(item.get("languages", "")),
                    "about": [str(item.get("about", "")), str(item.get("about_ar", ""))],
                    "license": str(item.get("license", "")), "repo": str(item.get("repo", ""))})
    # other folders there (labs of languages the platform no longer covers) are not offered
    return out


def samples() -> List[Dict[str, str]]:
    out = [{"id": "vulnerable", "name": "Vulnerable sample", "name_ar": "العيّنة الضعيفة",
            "path": str(SAMPLE), "kind": "folder"},
           {"id": "flutter", "name": "Flutter sample", "name_ar": "عيّنة Flutter",
            "path": str(FLUTTER_SAMPLE), "kind": "folder"}]
    if DEMO_APK.is_file():
        out.append({"id": "demo-apk", "name": "Demo APK", "name_ar": "تطبيق APK تجريبي",
                    "path": str(DEMO_APK), "kind": "app"})
    return [s for s in out if Path(s["path"]).exists()]


def traced() -> set:
    from ..engines import taint_lite
    from ..walker import CODE_LANGUAGES, RULE_LANGUAGE
    return {language for language in CODE_LANGUAGES
            if RULE_LANGUAGE.get(language, language) in taint_lite.SOURCES}


def facts() -> Dict[str, int]:
    """intro.facts(): the numbers of the introduction pages."""
    from ..engines import rules_engine, secrets
    from ..flutter.checks import CHECKS
    from ..pipeline import ENGINE_TEXT
    from ..walker import CODE_LANGUAGES, LANG_BY_EXT
    rules = rules_engine.all_rules()
    return {"languages": len(CODE_LANGUAGES), "extensions": len(LANG_BY_EXT),
            "rules": sum(1 for r in rules if r.enabled),
            "secrets": sum(1 for r in rules if r.enabled and r.kind == "secret")
                       + len(secrets.KNOWN_FORMATS),
            "checks": len(CHECKS), "engines": len(ENGINE_TEXT), "traced": len(traced())}


def language_table() -> List[Dict[str, Any]]:
    """intro.language_table(): name, extensions, active pattern rules and analysis depth."""
    from ..engines import rules_engine
    from ..walker import CODE_LANGUAGES, LANG_BY_EXT, RULE_LANGUAGE
    rules = rules_engine.load_rules()
    by_language: Dict[str, List[str]] = {}
    for ext, language in LANG_BY_EXT.items():
        by_language.setdefault(language, []).append(ext)
    followed = traced()
    rows = []
    for language in CODE_LANGUAGES:
        count = len(rules_engine.rules_for(RULE_LANGUAGE.get(language, language), rules))
        depth = ("ast" if language == "python" else "flutter" if language == "dart"
                 else "traced" if language in followed else "rules")
        rows.append({"id": language, "name": NAMES.get(language, language),
                     "extensions": sorted(by_language.get(language, [])), "rules": count,
                     "depth": depth})
    return rows


def app_card() -> Dict[str, Any]:
    from ..flutter import APP_SUFFIXES
    from ..flutter.checks import CHECKS
    return {"name": "Android apps", "extensions": list(APP_SUFFIXES), "checks": len(CHECKS)}


# ------------------------------------------------------------------ images
def image_path(name: str) -> Optional[Path]:
    """A file of docs/images: a plain name with an image extension, nothing else."""
    if not IMAGE_NAME.fullmatch(name or "") or name.startswith("."):
        return None
    path = IMAGES / name
    if path.suffix.lower() not in IMAGE_TYPES:
        return None
    try:
        resolved = path.resolve(strict=True)
        if resolved.parent != IMAGES.resolve() or not resolved.is_file():
            return None
    except (OSError, RuntimeError):
        return None
    return resolved


def _image_name(name: str, lang: str) -> Optional[str]:
    candidates = ["%s.ar.png" % name, "%s.png" % name]
    for candidate in candidates if lang == "ar" else candidates[::-1]:
        if (IMAGES / candidate).is_file():
            return candidate
    return None


def _image(name: str, lang: str, caption: str = "") -> str:
    found = _image_name(name, lang)
    return "\n![%s](/api/images/%s)\n" % (caption.replace("]", ""), found) if found else ""


# ------------------------------------------------------------------ pages
def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _table(header: List[str], rows: List[List[Any]]) -> str:
    lines = ["| " + " | ".join(_cell(h) for h in header) + " |",
             "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def index() -> List[Dict[str, Any]]:
    items = [{"id": page, "title": [en, ar], "kind": "page"} for page, en, ar in PAGES]
    for number, (path, ar, en) in enumerate(DOCUMENTS, start=1):
        if (ROOT / path).is_file():
            items.append({"id": "doc-%d" % number, "title": [en, ar], "kind": "document",
                          "path": path})
    return items


def page(page_id: str, lang: str = "en") -> Optional[str]:
    from ..ui.i18n import AR

    def t(text: str) -> str:
        return AR.get(text, text) if lang == "ar" else text

    i = 1 if lang == "ar" else 0
    if page_id.startswith("doc-"):
        try:
            number = int(page_id[4:])
        except ValueError:
            return None
        if not 1 <= number <= len(DOCUMENTS):
            return None
        return document(ROOT / DOCUMENTS[number - 1][0])
    if page_id == "quick-start":
        out = ["## %s\n" % t("How to use the tool")]
        out += ["%d. %s" % (n, step[i]) for n, step in enumerate(texts.QUICK_START, start=1)]
        out.append(_image("dashboard", "en", t("The dashboard after scanning the sample application")))
        out.append("## %s\n" % t("What each tab is for"))
        out.append(_table([t("Tab"), t("What it shows")],
                          [[tab[i], tab[2 + i]] for tab in texts.TABS]))
        out.append(_image("usage", lang, t("The steps as a diagram")))
        return "\n".join(out)
    if page_id == "settings":
        groups: Dict[str, list] = {}
        for item in texts.SETTINGS.values():
            groups.setdefault(item["group"][i], []).append(item)
        out = [t("The help next to each scan setting explains what it does."), ""]
        for group, items in groups.items():
            out.append("### %s\n" % group)
            out.append(_table([t("Setting"), t("What it does")],
                              [[it["label"][i], it["help"][i]] for it in items]))
        return "\n".join(out)
    if page_id == "rules":
        from .. import rulebook
        origins = rulebook.summary()["by_origin"]
        rows = [
            [t("Built in"), origins["builtin"]["total"], origins["builtin"]["enabled"],
             t("Written and tested with this tool, per language.")],
            [t("Imported"), origins["imported"]["total"], origins["imported"]["enabled"],
             t("Converted from Microsoft DevSkim (code patterns) and Gitleaks (credential "
               "formats), both MIT licensed. Each rule was checked automatically and measured "
               "on 2.4 million lines of well-known open-source code; noisy ones ship switched "
               "off.")],
            [t("Learned"), origins["learned"]["total"], origins["learned"]["enabled"],
             t("Proposed by the AI, validated automatically, approved by you in the Learning "
               "tab.")],
            [t("Your own"), origins["custom"]["total"], origins["custom"]["enabled"],
             t("Written by you in the Rules tab or in a YAML file.")]]
        return "\n".join([
            "## %s\n" % t("The rule set today"),
            _table([t("Origin"), t("Rules"), t("Active"), t("Where they come from")], rows),
            texts.RULE_GUIDE_AR if lang == "ar" else texts.RULE_GUIDE_EN,
            "### %s\n" % t("An empty rule to start from"),
            "```yaml\n%s\n```" % rulebook.TEMPLATE.rstrip(), _image("rules", lang)])
    if page_id == "flutter":
        return _flutter(t, i)
    if page_id == "diagrams":
        out = [t("The diagrams explain the project from the general picture to the details. "
                 "Each one starts with what it means."), ""]
        for item in texts.DIAGRAMS:
            out.append("## %s\n" % (item["title_ar"] if lang == "ar" else item["title_en"]))
            out.append(item["text_ar"] if lang == "ar" else item["text_en"])
            out.append(_image(item["name"], lang))
        return "\n".join(out)
    if page_id == "cli":
        out = [t("Everything the dashboard does can also be done from a terminal, in the "
                 "project folder."), ""]
        for command, en, ar in texts.CLI:
            out += [ar if lang == "ar" else en, "", "```bash\n%s\n```" % command, ""]
        return "\n".join(out)
    if page_id == "references":
        out = ["## %s\n" % t("References")]
        out += ["- [%s](%s) - %s" % (title, url, ar if lang == "ar" else en)
                for title, url, en, ar in texts.REFERENCES]
        out.append("\n## %s\n" % t("Limits"))
        out += ["- %s" % limit[i] for limit in texts.LIMITS]
        return "\n".join(out)
    return None


def _flutter(t, i: int) -> str:
    from ..cwe import MASVS_GROUPS, MOBILE_TOP10_2024
    from ..engines import rules_engine
    from ..flutter.checks import AREAS, CHECKS, TARGETS
    out = [texts.FLUTTER_GUIDE_AR if i else texts.FLUTTER_GUIDE_EN, ""]
    out.append("### %s\n" % (t("Checks of the Flutter / Android engine (%d)") % len(CHECKS)))
    out.append(t("Severity and confidence are the defaults: a finding can lower them, for "
                 "example when a setting is only implied by a default.") + "\n")
    out.append(_table([t("Check"), t("Title"), "CWE", t("Severity"), t("Confidence"), t("Area"),
                       t("Runs on")],
                      [[c.id, c.title_ar if i else c.title, c.cwe, t(c.severity.capitalize()),
                        c.confidence, AREAS[c.area][i], TARGETS[c.target][i]] for c in CHECKS]))
    rules = [rule for rule in rules_engine.all_rules() if rule.id.startswith(MOBILE_RULES)]
    secret = [rule for rule in rules if rule.kind == "secret"]
    dart = [rule for rule in rules if rule.kind != "secret" and rule.id.startswith("DART-")]
    around = [rule for rule in rules if rule.kind != "secret" and rule not in dart]
    out.append("### %s\n" % (t("Dart and Flutter rules (%d)") % len(rules)))
    kinds = [(dart, t("Dart code")), (around, t("Files around the app")),
             (secret, t("credential format"))]
    out.append(_table([t("Rule"), t("Title"), t("Kind"), "CWE", t("Severity"), t("State")],
                      [[r.id, r.title, kind, r.cwe, t(r.severity.capitalize()),
                        t("on") if r.enabled else t("off")] for group, kind in kinds for r in group]))
    out.append("### %s\n" % t("OWASP Mobile Top 10 (2024) and MASVS"))
    out.append(_table([t("Risk"), t("Name")], [[k, v[i]] for k, v in MOBILE_TOP10_2024.items()]))
    out.append(_table([t("Group"), t("Name")], [[k, v[i]] for k, v in MASVS_GROUPS.items()]))
    return "\n".join(out)


def document(path: Path) -> Optional[str]:
    """A Markdown document of the repository; its images in docs/images become
    api/images/<name> references, other images are left out."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    lines = []
    for line in text.splitlines():
        match = IMAGE_LINE.match(line)
        if match:
            target = (path.parent / match.group(3)).resolve()
            if target.parent == IMAGES.resolve() and image_path(target.name):
                lines.append("%s![%s](/api/images/%s)%s" % (match.group(1), match.group(2),
                                                          target.name, match.group(4)))
            continue
        lines.append(line)
    return "\n".join(lines)


def version() -> str:
    return __version__
