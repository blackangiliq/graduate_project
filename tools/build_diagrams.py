"""Draw the diagrams of docs/images (English and Arabic) from one description.

    python tools/build_diagrams.py            # writes docs/images/<name>.svg and .ar.svg
    python tools/build_diagrams.py --png      # also renders .png with a local Chrome/Edge

The diagrams describe the platform as it is: the web interface, the stack detection, the
engines and rules, the key checks, the AI auditor and the learning loop. Each diagram is a
column of rows of boxes, drawn as plain SVG (no Mermaid, no download); --png opens the SVG
in a headless Chrome or Edge with a temporary profile and takes a screenshot.
"""
from __future__ import annotations

import argparse
import html
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
sys.path.insert(0, str(ROOT))

Pair = Tuple[str, str]
WIDTH = 1400
MARGIN = 40
GAP = 22
ROW_GAP = 46
FONT = "'Segoe UI', 'Noto Sans Arabic', 'Noto Sans', Tahoma, Arial, sans-serif"
TONES = {   # fill, stroke, title colour
    "in": ("#e8f1fd", "#2563eb", "#1d4ed8"),
    "web": ("#e6f6f4", "#0f766e", "#0f766e"),
    "engine": ("#f3f4f6", "#4b5563", "#111827"),
    "mobile": ("#ecfdf3", "#16a34a", "#15803d"),
    "ai": ("#f5f0ff", "#7c3aed", "#6d28d9"),
    "key": ("#fff7ed", "#ea580c", "#c2410c"),
    "data": ("#fefce8", "#ca8a04", "#a16207"),
    "out": ("#fdf2f8", "#db2777", "#be185d"),
    "bad": ("#fef2f2", "#dc2626", "#b91c1c"),
}


def numbers() -> Dict[str, int]:
    """The counts the diagrams quote, read from the code."""
    try:
        from sca import rulebook
        from sca.engines.secrets import KNOWN_FORMATS
        from sca.flutter.checks import CHECKS
        from sca.walker import CODE_LANGUAGES, LANG_BY_EXT
        summary = rulebook.summary()
        return {"rules": summary["total"], "builtin": summary["by_origin"]["builtin"]["total"],
                "imported": summary["by_origin"]["imported"]["total"],
                "languages": len(CODE_LANGUAGES), "extensions": len(LANG_BY_EXT),
                "formats": len(KNOWN_FORMATS), "checks": len(CHECKS)}
    except Exception:                      # noqa: BLE001 - drawing must not need a scan
        return {"rules": 611, "builtin": 246, "imported": 365, "languages": 7,
                "extensions": 43, "formats": 12, "checks": 52}


def box(title: Pair, lines: Sequence[Pair] = (), tone: str = "engine") -> Dict:
    return {"title": title, "lines": list(lines), "tone": tone}


def diagrams() -> Dict[str, Dict]:
    n = numbers()
    rules = "%d rules (%d built in, %d imported)" % (n["rules"], n["builtin"], n["imported"])
    rules_ar = "%d قاعدة (%d مضمّنة و %d مستوردة)" % (n["rules"], n["builtin"], n["imported"])
    return {
        "overview": {
            "title": ("Secure Code Analyzer: the platform on one page",
                      "محلّل الكود الآمن: المنصة في صفحة واحدة"),
            "rows": [
                [box(("Web interface (React)", "الواجهة (React)"),
                     [("New scan, Results, Rules, AI Lab, History, Guide",
                       "فحص جديد، النتائج، القواعد، مختبر الذكاء، السجل، الدليل"),
                      ("English / Arabic, light / dark", "عربي / إنجليزي، فاتح / داكن")], "in"),
                 box(("Command line", "سطر الأوامر"),
                     [("python -m sca scan | rules | learn | ui", "python -m sca scan | rules | learn | ui")], "in"),
                 box(("Classic dashboard", "الواجهة الكلاسيكية"),
                     [("python -m sca ui --classic (Streamlit)", "python -m sca ui --classic (Streamlit)")], "in")],
                [box(("Local web server and JSON API (sca/web)", "خادم ويب محلي وواجهة JSON (sca/web)"),
                     [("127.0.0.1 only, token in every request, Host and Origin checks, strict CSP",
                       "على 127.0.0.1 فقط، رمز في كل طلب، فحص Host و Origin، CSP صارم"),
                      ("background jobs: scans, key tests, learning, AI audit",
                       "مهام في الخلفية: الفحص، اختبار المفاتيح، التعلّم، تدقيق الذكاء")], "web")],
                [box(("Recognise the stack", "التعرّف على التقنيات"),
                     [("Android, Kotlin, Flutter, APK/AAB", "Android و Kotlin و Flutter و APK/AAB"),
                      ("Next.js, Express, Node.js, Laravel, PHP", "Next.js و Express و Node.js و Laravel و PHP"),
                      ("Django, Flask, FastAPI, Python, Java", "Django و Flask و FastAPI و Python و Java")], "mobile"),
                 box(("Analyse (the pipeline)", "التحليل (مسار الفحص)"),
                     [(rules, rules_ar),
                      ("secrets: %d formats + rules + entropy" % n["formats"],
                       "الأسرار: %d صيغة + قواعد + عشوائية" % n["formats"]),
                      ("input tracing, Python AST, %d app checks" % n["checks"],
                       "تتبّع المدخلات، شجرة بايثون، %d فحص للتطبيقات" % n["checks"])], "engine"),
                 box(("Keys and APIs", "المفاتيح والواجهات"),
                     [("inventory of keys, addresses and calls", "جرد المفاتيح والعناوين والطلبات"),
                      ("live read-only test of every key", "اختبار حي للقراءة فقط لكل مفتاح"),
                      ("danger 0-10 and damage, kept", "الخطورة 0-10 والضرر، محفوظة")], "key")],
                [box(("AI (optional, local or cloud)", "الذكاء الاصطناعي (اختياري، محلي أو سحابي)"),
                     [("review and deep scan of findings", "مراجعة النتائج والفحص العميق"),
                      ("AI auditor with the analyzer's tools", "المدقّق الذكي بأدوات المحلّل"),
                      ("writes rules that must pass every check", "يكتب قواعد يجب أن تجتاز كل الفحوص")], "ai"),
                 box(("Learning and your reviews", "التعلّم ومراجعاتك"),
                     [("real / false alarm remembered per project", "حقيقية / إنذار كاذب تُتذكّر لكل مشروع"),
                      ("rule confidence from your reviews", "ثقة القاعدة من مراجعاتك"),
                      ("new rules wait for your approval", "القواعد الجديدة تنتظر موافقتك")], "ai")],
                [box(("Results", "النتائج"),
                     [("grade and score, OWASP Top 10, Mobile Top 10, MASVS",
                       "التقدير والدرجة، OWASP Top 10 و Mobile Top 10 و MASVS"),
                      ("reports: HTML, PDF, SARIF, JSON", "التقارير: HTML و PDF و SARIF و JSON"),
                      ("history (SQLite) with key test results", "السجل (SQLite) مع نتائج اختبار المفاتيح")], "out")],
            ]},
        "usage": {
            "title": ("Using the platform, step by step", "استخدام المنصة خطوة بخطوة"),
            "rows": [
                [box(("1. Start", "1. التشغيل"),
                     [("python -m sca ui  (opens the browser)", "python -m sca ui  (يفتح المتصفح)")], "in")],
                [box(("2. Choose what to analyse", "2. اختر ما تريد تحليله"),
                     [("a project folder, an APK/AAB, a ZIP, or drop files",
                       "مجلد مشروع أو APK/AAB أو ZIP، أو أفلت الملفات"),
                      ("the stack is recognised at once", "يُتعرّف على التقنيات مباشرة")], "in")],
                [box(("3. Analyze", "3. حلّل"),
                     [("one button; settings are optional", "زر واحد؛ الإعدادات اختيارية"),
                      ("progress step by step; your code is never run",
                       "التقدّم خطوة بخطوة؛ لا يُنفَّذ كودك أبداً")], "web")],
                [box(("4. Read the findings", "4. اقرأ النتائج"),
                     [("highest risk first, code, why, fix", "الأخطر أولاً، الكود، السبب، الإصلاح"),
                      ("Real weakness / False alarm", "ثغرة حقيقية / إنذار كاذب")], "engine"),
                 box(("5. Test the keys", "5. اختبر المفاتيح"),
                     [("one button, with your consent", "زر واحد بموافقتك"),
                      ("works? danger? damage? kept with the scan",
                       "هل يعمل؟ ما الخطورة؟ ما الضرر؟ يُحفظ مع الفحص")], "key")],
                [box(("6. Ask the AI auditor", "6. اسأل المدقّق الذكي"),
                     [("it reads the report and the code", "يقرأ التقرير والكود"),
                      ("checks findings, proposes rules", "يتحقق من النتائج ويقترح قواعد")], "ai"),
                 box(("7. Approve new rules", "7. وافق على القواعد الجديدة"),
                     [("Rules page or AI Lab > Learning", "صفحة القواعد أو مختبر الذكاء ← التعلّم")], "ai")],
                [box(("8. Share the report", "8. شارك التقرير"),
                     [("HTML, PDF, SARIF for GitHub, JSON", "HTML و PDF و SARIF لـ GitHub و JSON")], "out")],
            ]},
        "pipeline": {
            "title": ("The scan pipeline", "مسار الفحص"),
            "rows": [
                [box(("0. Recognise", "0. التعرّف"),
                     [("manifests and file names: package.json, composer.json,",
                       "ملفات التعريف والأسماء: package.json و composer.json"),
                      ("build.gradle, pubspec.yaml, requirements.txt ...", "build.gradle و pubspec.yaml و requirements.txt ...")], "mobile")],
                [box(("1. Collect", "1. الجمع"),
                     [("%d languages, %d file types" % (n["languages"], n["extensions"]),
                       "%d لغات، %d نوع ملف" % (n["languages"], n["extensions"])),
                      ("APK/AAB decoded: DEX, resources, Dart AOT strings",
                       "فك APK/AAB: DEX والموارد ونصوص Dart المترجمة")], "in")],
                [box(("2. Detect", "2. الاكتشاف"),
                     [("secrets engine", "محرك الأسرار"), ("pattern rules", "قواعد الأنماط"),
                      ("Python AST taint", "تتبّع بايثون (AST)")], "engine"),
                 box(("2. Detect (apps)", "2. الاكتشاف (التطبيقات)"),
                     [("%d checks: manifest, network config," % n["checks"],
                       "%d فحصاً: manifest وإعدادات الشبكة" % n["checks"]),
                      ("Gradle, signing, Info.plist, pubspec", "Gradle والتوقيع و Info.plist و pubspec")], "mobile"),
                 box(("2. Optional tools", "2. أدوات اختيارية"),
                     [("Bandit, Opengrep/Semgrep, Gitleaks", "Bandit و Opengrep/Semgrep و Gitleaks")], "engine")],
                [box(("3. Refine", "3. التنقيح"),
                     [("input tracing (Express, Next.js, Laravel, Android intents, Ktor)",
                       "تتبّع المدخلات (Express و Next.js و Laravel و Intents و Ktor)"),
                      ("confidence from your reviews", "الثقة من مراجعاتك")], "engine")],
                [box(("4. Merge", "4. الدمج"),
                     [("one finding per weakness, CWE, OWASP, MASVS",
                       "نتيجة واحدة لكل ثغرة، CWE و OWASP و MASVS")], "engine"),
                 box(("5. ML", "5. التعلّم الآلي"),
                     [("second opinion per finding", "رأي ثانٍ لكل نتيجة")], "ai"),
                 box(("6. AI", "6. الذكاء الاصطناعي"),
                     [("review, deep scan (optional)", "مراجعة وفحص عميق (اختياري)")], "ai")],
                [box(("7. Assess", "7. التقييم"),
                     [("confirmed / probable, risk 0-10, grade A-F",
                       "مؤكَّدة / محتملة، خطر 0-10، تقدير A-F")], "out"),
                 box(("8. Keys", "8. المفاتيح"),
                     [("inventory, danger, live test on request", "الجرد والخطورة والاختبار الحي عند الطلب")], "key")],
            ]},
        "taint": {
            "title": ("Taint analysis: does user input reach a dangerous call?",
                      "تحليل التلوّث: هل تصل مدخلات المستخدم إلى استدعاء خطر؟"),
            "rows": [
                [box(("Source: outside data", "المصدر: بيانات خارجية"),
                     [("req.query / req.body (Express)", "req.query / req.body (Express)"),
                      ("searchParams, context.query (Next.js)", "searchParams و context.query (Next.js)"),
                      ("$request->input(), $_GET (Laravel, PHP)", "$request->input() و $_GET (Laravel و PHP)"),
                      ("getStringExtra, intent.data, call.parameters (Android, Ktor)",
                       "getStringExtra و intent.data و call.parameters (Android و Ktor)")], "in")],
                [box(("Propagation", "الانتشار"),
                     [("assignments, string templates (\"$x\", `${x}`), concatenation",
                       "الإسناد وقوالب النصوص (\"$x\" و `${x}`) والدمج"),
                      ("Python: across functions (AST summaries)", "بايثون: عبر الدوال (ملخصات AST)")], "engine")],
                [box(("Sanitizer", "التعقيم"),
                     [("intval, escapeshellarg, parameters (?), toIntOrNull ...",
                       "intval و escapeshellarg والمعاملات (?) و toIntOrNull ...")], "mobile"),
                 box(("No sanitizer", "دون تعقيم"),
                     [("the value stays tainted", "تبقى القيمة ملوّثة")], "bad")],
                [box(("Sink: dangerous call", "المصبّ: استدعاء خطر"),
                     [("SQL, shell, file path, redirect, HTML, WebView.loadUrl",
                       "SQL وأوامر النظام ومسار الملف والتحويل و HTML و WebView.loadUrl"),
                      ("traced: the finding can be confirmed", "متتبَّعة: يمكن تأكيد النتيجة")], "bad")],
            ]},
        "finding-status": {
            "title": ("How a finding is decided", "كيف تُحسم النتيجة"),
            "rows": [
                [box(("A finding", "نتيجة"),
                     [("from one or more rules and engines", "من قاعدة أو محرك أو أكثر")], "engine")],
                [box(("Confirmed", "مؤكَّدة"),
                     [("input traced to the sink, or the weakness is the line itself",
                       "مدخلات متتبَّعة إلى المصبّ، أو الثغرة صفة في السطر نفسه"),
                      ("(weak crypto, hard-coded key)", "(تشفير ضعيف، مفتاح مكتوب)")], "bad"),
                 box(("Probable", "محتملة"),
                     [("a pattern without proof of a path", "نمط دون إثبات مسار"),
                      ("strict mode: needs review", "الوضع الصارم: تحتاج مراجعة")], "key")],
                [box(("Your review", "مراجعتك"),
                     [("Real weakness: kept, confidence up", "ثغرة حقيقية: تبقى وترتفع الثقة"),
                      ("False alarm: dismissed in later scans too", "إنذار كاذب: تُستبعد في الفحوص القادمة أيضاً")], "in"),
                 box(("AI review (optional)", "مراجعة الذكاء (اختيارية)"),
                     [("true / false / uncertain, with a reason", "حقيقية / كاذبة / غير مؤكدة مع السبب")], "ai")],
                [box(("Score", "الدرجة"),
                     [("risk 0-10 per finding, project score 0-100, grade A-F",
                       "خطر 0-10 لكل نتيجة، درجة المشروع 0-100، تقدير A-F")], "out")],
            ]},
        "learning-loop": {
            "title": ("The learning loop: from an AI discovery to an approved rule",
                      "حلقة التعلّم: من اكتشاف الذكاء إلى قاعدة معتمدة"),
            "rows": [
                [box(("AI deep scan or AI auditor", "الفحص العميق أو المدقّق الذكي"),
                     [("finds what no rule reported", "يجد ما لم تبلّغ عنه أي قاعدة")], "ai"),
                 box(("Your reviews", "مراجعاتك"),
                     [("false alarms become exclusions", "الإنذارات الكاذبة تصبح استثناءات")], "in"),
                 box(("Coverage gaps", "ثغرات التغطية"),
                     [("languages without rules for a CWE", "لغات بلا قواعد لنوع ثغرة")], "engine")],
                [box(("A candidate rule", "قاعدة مرشّحة"),
                     [("pattern, examples, CWE, evidence line", "النمط والأمثلة و CWE وسطر الدليل")], "ai")],
                [box(("Automatic checks", "الفحوص الآلية"),
                     [("schema, compiles, fast (sandbox), specific, evidence,",
                       "البنية، الترجمة، السرعة (معزول)، التحديد، الدليل،"),
                      ("examples, clean corpus, blast radius, novelty",
                       "الأمثلة، الكود النظيف، مدى الأثر، الجِدّة")], "engine")],
                [box(("Rejected automatically", "رُفضت آلياً"),
                     [("the reasons go back to the model once", "تُعاد الأسباب إلى النموذج مرة واحدة")], "bad"),
                 box(("Waiting for you", "بانتظارك"),
                     [("AI Lab > Learning: Approve / Reject", "مختبر الذكاء ← التعلّم: موافقة / رفض")], "key")],
                [box(("Active rule", "قاعدة فعّالة"),
                     [("found statically from the next scan, no AI needed",
                       "تُكتشف ستاتيكياً من الفحص القادم دون ذكاء اصطناعي")], "out")],
            ]},
        "rules": {
            "title": ("Where the rules come from and how you control them",
                      "مصدر القواعد وكيف تتحكم فيها"),
            "rows": [
                [box(("Built in", "مضمّنة"),
                     [("%d: web, Android, Kotlin, Flutter," % n["builtin"],
                       "%d: الويب و Android و Kotlin و Flutter" % n["builtin"]),
                      ("Laravel, Express, Next.js, AI keys", "و Laravel و Express و Next.js ومفاتيح الذكاء")], "web"),
                 box(("Imported", "مستوردة"),
                     [("%d: Gitleaks, DevSkim, Betterleaks, CodeQL" % n["imported"],
                       "%d: Gitleaks و DevSkim و Betterleaks و CodeQL" % n["imported"]),
                      ("licences and sources recorded", "التراخيص والمصادر مسجّلة")], "in"),
                 box(("Learned and yours", "متعلَّمة ومن كتابتك"),
                     [("approved AI rules, the guided editor", "قواعد الذكاء المعتمدة والمحرّر الموجَّه")], "ai")],
                [box(("Vetting", "التدقيق"),
                     [("own examples must match, safe ones must not", "أمثلتها الضعيفة تطابق والآمنة لا تطابق"),
                      ("no slow patterns, false alarms checked on real projects",
                       "لا أنماط بطيئة، والإنذارات الكاذبة تُفحص على مشاريع حقيقية")], "engine")],
                [box(("You control them (Rules page)", "تتحكم فيها (صفحة القواعد)"),
                     [("switch on/off, edit (undo any time), write new ones",
                       "تفعيل/تعطيل، تعديل (يمكن التراجع)، كتابة قواعد جديدة"),
                      ("coloured pattern with explanations, live tests, regex help",
                       "نمط ملوّن مع الشرح، اختبار حي، مساعدة التعابير النمطية")], "key")],
                [box(("Engines read them", "المحركات تقرأها"),
                     [("pattern rules per language, secret rules for every file",
                       "قواعد الأنماط لكل لغة، وقواعد الأسرار لكل ملف")], "out")],
            ]},
        "keys": {
            "title": ("Keys: from a string in the app to a kept danger score",
                      "المفاتيح: من نص في التطبيق إلى درجة خطورة محفوظة"),
            "rows": [
                [box(("Found", "الاكتشاف"),
                     [("secrets engine, AI key rules, .env, resources, DEX, Dart strings",
                       "محرك الأسرار، قواعد مفاتيح الذكاء، .env والموارد و DEX ونصوص Dart"),
                      ("masked everywhere they are shown", "مخفية في كل مكان تُعرض فيه")], "in")],
                [box(("Identified", "التعريف"),
                     [("the provider from the format or the name next to it",
                       "المزوّد من الصيغة أو من الاسم المجاور"),
                      ("OpenAI, Anthropic, Groq, Gemini, Stripe, AWS, GitHub ...",
                       "OpenAI و Anthropic و Groq و Gemini و Stripe و AWS و GitHub ...")], "engine")],
                [box(("Live test (with your consent)", "اختبار حي (بموافقتك)"),
                     [("one read-only request to the provider's own address",
                       "طلب قراءة واحد إلى عنوان المزوّد الرسمي"),
                      ("works / restricted / rejected", "يعمل / مقيَّد / مرفوض")], "key"),
                 box(("No request possible", "لا يمكن الطلب"),
                     [("passwords, private keys, webhooks:", "كلمات المرور والمفاتيح الخاصة والـ webhook:"),
                      ("assessed from what and where they are", "تُقيَّم بحسب نوعها ومكانها")], "engine")],
                [box(("Danger 0-10 and damage", "الخطورة 0-10 والضرر"),
                     [("severity, provider impact, in the app or in code, test result",
                       "الشدة وأثر المزوّد وموضعه (تطبيق أو كود) ونتيجة الاختبار"),
                      ("costs, data, messages, money, code, infrastructure ...",
                       "تكاليف، بيانات، رسائل، مال، كود، بنية تحتية ...")], "bad")],
                [box(("Kept with the scan", "يُحفظ مع الفحص"),
                     [("history, APIs & keys page, HTML/PDF/JSON reports",
                       "السجل وصفحة الواجهات والمفاتيح وتقارير HTML/PDF/JSON")], "out")],
            ]},
    }


# ---------------------------------------------------------------------- drawing
def _width_of(text: str, size: float) -> float:
    arabic = sum(1 for ch in text if "\u0600" <= ch <= "\u06ff")
    return (len(text) - arabic) * size * 0.56 + arabic * size * 0.5


def _wrap(text: str, size: float, width: float) -> List[str]:
    words, lines, line = text.split(), [], ""
    for word in words:
        trial = (line + " " + word).strip()
        if line and _width_of(trial, size) > width:
            lines.append(line)
            line = word
        else:
            line = trial
    if line:
        lines.append(line)
    return lines or [""]


def render(diagram: Dict, lang: str) -> str:
    rtl = lang == "ar"
    pick = (lambda pair: pair[1]) if rtl else (lambda pair: pair[0])
    title_size, head_size, line_size = 26, 17, 14.5
    y = MARGIN
    parts: List[str] = []
    title_lines = _wrap(pick(diagram["title"]), title_size, WIDTH - 2 * MARGIN)
    for text in title_lines:
        y += title_size + 6
        parts.append('<text x="%d" y="%d" class="title">%s</text>' % (WIDTH // 2, y, html.escape(text)))
    y += 26
    centres: List[List[Tuple[float, float, float]]] = []
    for row in diagram["rows"]:
        count = len(row)
        width = (WIDTH - 2 * MARGIN - GAP * (count - 1)) / count
        laid = []
        for item in row:
            heads = _wrap(pick(item["title"]), head_size, width - 28)
            lines = [part for line in item["lines"] for part in _wrap("• " + pick(line), line_size, width - 32)]
            height = 22 + len(heads) * (head_size + 6) + 6 + len(lines) * (line_size + 7) + 12
            laid.append((item, heads, lines, height))
        row_height = max(h for *_, h in laid)
        row_centres = []
        order = list(enumerate(laid))
        for index, (item, heads, lines, _) in order:
            slot = (count - 1 - index) if rtl else index
            x = MARGIN + slot * (width + GAP)
            fill, stroke, colour = TONES[item["tone"]]
            parts.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" rx="14" fill="%s" '
                         'stroke="%s" stroke-width="2"/>' % (x, y, width, row_height, fill, stroke))
            ty = y + 14
            for head in heads:
                ty += head_size + 6
                parts.append('<text x="%.1f" y="%d" class="head" fill="%s">%s</text>'
                             % (x + width / 2, ty, colour, html.escape(head)))
            ty += 8
            for line in lines:
                ty += line_size + 7
                if rtl:
                    parts.append('<text x="%.1f" y="%d" class="line" direction="rtl" '
                                 'text-anchor="start">%s</text>' % (x + width - 16, ty, html.escape(line)))
                else:
                    parts.append('<text x="%.1f" y="%d" class="line" text-anchor="start">%s</text>'
                                 % (x + 16, ty, html.escape(line)))
            row_centres.append((x + width / 2, y, y + row_height))
        centres.append(row_centres)
        y += row_height + ROW_GAP
    # arrows between consecutive rows: from every box of a row to every box of the next row
    # when one of the rows has a single box, else box to box below
    arrows: List[str] = []
    for upper, lower in zip(centres, centres[1:]):
        pairs = ([(u, lower[0]) for u in upper] if len(lower) == 1 else
                 [(upper[0], l) for l in lower] if len(upper) == 1 else
                 list(zip(upper, lower)))
        for (ux, _, ubottom), (lx, ltop, _) in pairs:
            arrows.append('<path d="M%.1f %d C %.1f %d, %.1f %d, %.1f %d" class="arrow"/>'
                          % (ux, ubottom + 2, ux, ubottom + ROW_GAP / 2, lx, ltop - ROW_GAP / 2,
                             lx, ltop - 6))
    height = y - ROW_GAP + MARGIN
    style = ("text{font-family:%s} .title{font-size:%dpx;font-weight:700;fill:#111827;"
             "text-anchor:middle} .head{font-size:%dpx;font-weight:700;text-anchor:middle} "
             ".line{font-size:%spx;fill:#1f2937} .arrow{fill:none;stroke:#64748b;"
             "stroke-width:2.2;marker-end:url(#tip)}" % (FONT, title_size, head_size, line_size))
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d"'
            ' lang="%s">\n<defs><marker id="tip" viewBox="0 0 10 10" refX="8" refY="5" '
            'markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z"'
            ' fill="#64748b"/></marker><style>%s</style></defs>\n<rect width="100%%" height="100%%"'
            ' fill="#ffffff"/>\n%s\n%s\n</svg>\n'
            % (WIDTH, height, WIDTH, height, lang, style, "\n".join(arrows), "\n".join(parts)))


def browser() -> str:
    for path in (os.environ.get("SCA_CHROME", ""),
                 r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                 r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                 r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                 shutil.which("google-chrome") or "", shutil.which("chromium") or "",
                 shutil.which("chromium-browser") or ""):
        if path and Path(path).exists():
            return path
    return ""


def to_png(svg: Path, png: Path, chrome: str) -> None:
    text = svg.read_text(encoding="utf-8")
    width = int(text.split('width="', 1)[1].split('"', 1)[0])
    height = int(text.split('height="', 1)[1].split('"', 1)[0])
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-first-run",
                        "--hide-scrollbars", "--user-data-dir=" + profile,
                        "--force-device-scale-factor=1.5",
                        "--window-size=%d,%d" % (width, height),
                        "--screenshot=" + str(png), svg.resolve().as_uri()],
                       check=True, capture_output=True, timeout=120)


def main(argv: Sequence[str] = ()) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--png", action="store_true", help="also write PNG images")
    args = parser.parse_args(list(argv) or None)
    OUT.mkdir(parents=True, exist_ok=True)
    chrome = browser() if args.png else ""
    if args.png and not chrome:
        print("No Chrome or Edge found: writing SVG only (set SCA_CHROME).")
    for name, diagram in diagrams().items():
        for lang, suffix in (("en", ""), ("ar", ".ar")):
            svg = OUT / ("%s%s.svg" % (name, suffix))
            svg.write_text(render(diagram, lang), encoding="utf-8")
            if chrome:
                to_png(svg, OUT / ("%s%s.png" % (name, suffix)), chrome)
            print("wrote", svg.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
