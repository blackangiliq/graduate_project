"""Texts shared by the scan workspace and the Guide tab, in English and Arabic.

Every setting of the dashboard is described once, in SETTINGS: the workspace shows the text as
the tooltip of the control, and the Guide tab prints all of them as a table. Keeping one
source means the help can never disagree with itself.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

# key -> group, label (en, ar), help (en, ar)
SETTINGS: Dict[str, Dict[str, Tuple[str, str]]] = {
    "ui_lang": {
        "group": ("General", "عام"),
        "label": ("Language", "اللغة"),
        "help": ("Language of the dashboard, of the explanations under each finding and of "
                 "the reports. Code, rule ids and CWE numbers stay in English.",
                 "لغة الواجهة ولغة الشرح تحت كل نتيجة ولغة التقارير. الكود وأسماء القواعد "
                 "وأرقام CWE تبقى بالإنجليزية."),
    },
    "target": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Project path", "مسار المشروع"),
        "help": ("Enter a source file, a source project, an Android package or a folder containing base.apk and its splits. "
                 "The scanner skips folders such as node_modules, .git and venv.",
                 "أدخل مسار ملف أو مشروع مصدري أو حزمة أندرويد أو مجلد يحوي base.apk وأجزاءه. "
                 "يتجاوز الفاحص مجلدات مثل node_modules و .git و venv."),
    },
    "browse": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Choose folder", "اختيار مجلد"),
        "help": ("Opens the folder dialog of your operating system.",
                 "يفتح نافذة اختيار المجلد في نظام التشغيل."),
    },
    "sample": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Use sample", "استخدم العيّنة"),
        "help": ("Scan the deliberately vulnerable demo app that ships with the tool "
                 "(64 known vulnerabilities).",
                 "يفحص التطبيق التجريبي المليء بالثغرات عمداً والمرفق مع الأداة "
                 "(64 ثغرة معروفة)."),
    },
    "use_rules": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Pattern rules", "قواعد الأنماط"),
        "help": ("Runs every active rule on every code line: the built-in rules, the rules "
                 "imported from DevSkim, the rules learned from the AI and your own rules. "
                 "Manage them in the Rules tab.",
                 "يشغّل كل قاعدة فعّالة على كل سطر كود: القواعد المدمجة، والمستوردة من "
                 "DevSkim، والمتعلَّمة من الذكاء الاصطناعي، وقواعدك الخاصة. تُدار من تبويب "
                 "القواعد."),
    },
    "use_ast": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Python AST taint analysis", "تحليل بايثون (AST وتتبّع التلوّث)"),
        "help": ("Parses Python files into a syntax tree and follows user input from where it "
                 "enters (a request parameter) to where it becomes dangerous (an SQL query, "
                 "a shell command), also across functions of the same file.",
                 "يحوّل ملفات بايثون إلى شجرة بنية ويتتبّع مدخلات المستخدم من مكان دخولها "
                 "(مثل متغيّر الطلب) إلى المكان الخطر (استعلام SQL أو أمر نظام)، وكذلك عبر "
                 "الدوال داخل الملف نفسه."),
    },
    "use_secrets": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Secrets detection", "كشف الأسرار"),
        "help": ("Finds hard-coded passwords, API keys and tokens: known key formats (the "
                 "built-in ones plus those imported from Gitleaks) and sensitive variable "
                 "names assigned a random-looking value. Open a result to see the value and its source line.",
                 "يجد كلمات المرور والمفاتيح المكتوبة داخل الكود: صيغ المفاتيح المعروفة "
                 "(المدمجة والمستوردة من Gitleaks) والمتغيّرات ذات الأسماء الحساسة المسنَد "
                 "إليها قيمة عشوائية الشكل. افتح النتيجة لرؤية القيمة وسطرها في الملف."),
    },
    "use_bandit": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Bandit", "Bandit"),
        "help": ("An established open-source Python security scanner, used as a second "
                 "opinion. Installed with the requirements.",
                 "أداة مفتوحة المصدر معروفة لفحص أمان بايثون، تُستخدم كرأي ثانٍ. تُنصَّب مع "
                 "المتطلبات."),
    },
    "use_semgrep": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Opengrep / Semgrep", "Opengrep / Semgrep"),
        "help": ("An external multi-language scanner. Optional: it runs only if you "
                 "installed opengrep or semgrep yourself.",
                 "ماسح خارجي متعدد اللغات. اختياري: يعمل فقط إن نصّبت opengrep أو semgrep "
                 "بنفسك."),
    },
    "use_gitleaks": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Gitleaks", "Gitleaks"),
        "help": ("The external Gitleaks program. Optional. Its key formats are already "
                 "imported into the built-in secrets engine, so you rarely need it.",
                 "برنامج Gitleaks الخارجي. اختياري. صيغ مفاتيحه مستوردة أصلاً إلى محرك "
                 "الأسرار المدمج، فقلّما تحتاجه."),
    },
    "use_taint_lite": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Input tracing for other languages", "تتبّع المدخلات للغات الأخرى"),
        "help": ("For JavaScript/TypeScript, PHP, Java, Kotlin and Dart: checks whether a "
                 "variable on the flagged line was filled from user input a few lines "
                 "earlier. If yes, the finding is marked as traced and can be confirmed.",
                 "في JavaScript/TypeScript و PHP و Java و Kotlin و Dart: يتحقق هل المتغيّر "
                 "في السطر المبلَّغ عنه أُخذ من مدخلات المستخدم قبل بضعة أسطر. إن كان كذلك "
                 "تُعلَّم النتيجة بأنها متتبَّعة ويمكن تأكيدها."),
    },
    "exclude_dirs": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Folders to skip", "مجلدات تُتجاوز"),
        "help": ("Extra folder names to leave out, separated by commas, for example: "
                 "docs, third_party.",
                 "أسماء مجلدات إضافية لا تُفحص، مفصولة بفواصل، مثل: docs, third_party."),
    },
    "use_ml": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("ML classifier (second opinion)", "مصنّف تعلّم الآلة (رأي ثانٍ)"),
        "help": ("A small model trained on vulnerable and safe code lines scores each "
                 "finding between 0 and 100%. It counts for a quarter of the confidence and "
                 "is retrained with the lines you review. Runs on this computer.",
                 "نموذج صغير مدرَّب على أسطر كود مصابة وآمنة يعطي كل نتيجة درجة بين 0 و100%. "
                 "وزنه ربع الثقة، ويُعاد تدريبه بالأسطر التي تراجعها. يعمل على هذا الحاسوب."),
    },
    "provider": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("AI provider", "مزوّد الذكاء الاصطناعي"),
        "help": ("Where the large language model runs: Ollama (on this computer, nothing "
                 "leaves it) or a cloud API (OpenAI, Gemini, Anthropic, OpenRouter, Groq, "
                 "DeepSeek, Mistral, or any OpenAI-compatible address).",
                 "أين يعمل النموذج اللغوي: Ollama (على هذا الحاسوب ولا يخرج منه شيء) أو "
                 "خدمة سحابية (OpenAI أو Gemini أو Anthropic أو OpenRouter أو Groq أو "
                 "DeepSeek أو Mistral أو أي عنوان متوافق مع OpenAI)."),
    },
    "base_url": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("API address", "عنوان الـ API"),
        "help": ("The address of the provider. Filled in for you; change it only for a "
                 "proxy or a self-hosted server.",
                 "عنوان المزوّد. يُملأ تلقائياً، وغيّره فقط لوسيط (proxy) أو خادم خاص."),
    },
    "api_key": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("API key", "مفتاح الـ API"),
        "help": ("Kept in memory. Press 'Save AI settings' to store it in the .env file of "
                 "this project (git-ignored). It is never written to reports or the database.",
                 "يبقى في الذاكرة. اضغط «حفظ إعدادات الذكاء الاصطناعي» لتخزينه في ملف ‎.env "
                 "داخل المشروع (مستثنى من git). لا يُكتب أبداً في التقارير أو قاعدة البيانات."),
    },
    "model": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Model", "النموذج"),
        "help": ("The model name exactly as the provider lists it.",
                 "اسم النموذج كما يكتبه المزوّد تماماً."),
    },
    "use_llm": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("AI review of findings", "مراجعة النتائج بالذكاء الاصطناعي"),
        "help": ("The model reads each finding with its surrounding code, says whether it is "
                 "real, explains it and proposes a fix. A finding it judges false is kept "
                 "and labelled, never deleted.",
                 "يقرأ النموذج كل نتيجة مع الكود المحيط بها، ويقول هل هي حقيقية، ويشرحها "
                 "ويقترح إصلاحاً. النتيجة التي يحكم بأنها كاذبة تبقى وتُعلَّم ولا تُحذف."),
    },
    "deep": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Deep scan (AI audits whole files)", "الفحص العميق (النموذج يدقق ملفات كاملة)"),
        "help": ("Slower and uses more requests. Finds issues the static engines miss, "
                 "which the tool can then turn into new rules.",
                 "أبطأ ويستهلك طلبات أكثر. يكتشف ما لا تجده المحركات الستاتيكية، ثم تحوّله "
                 "الأداة إلى قواعد جديدة."),
    },
    "llm_max": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Findings the AI reviews", "عدد النتائج التي يراجعها النموذج"),
        "help": ("The most severe findings go first. Each one costs one request.",
                 "تُراجَع الأخطر أولاً. كل نتيجة تكلّف طلباً واحداً."),
    },
    "deep_max_files": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Files in a deep scan", "عدد ملفات الفحص العميق"),
        "help": ("How many files the model audits in a deep scan. Files with the most "
                 "findings and the most user input go first.",
                 "عدد الملفات التي يدققها النموذج في الفحص العميق. تُقدَّم الملفات الأكثر "
                 "نتائجَ ومدخلاتٍ."),
    },
    "llm_timeout": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Seconds to wait for an answer", "ثواني انتظار الجواب"),
        "help": ("Raise it for a slow local model.", "ارفعها إن كان النموذج المحلي بطيئاً."),
    },
    "save_ai": {
        "group": ("3. Artificial intelligence", "3. الذكاء الاصطناعي"),
        "label": ("Save AI settings", "حفظ إعدادات الذكاء الاصطناعي"),
        "help": ("Stores the provider, model and key in the git-ignored .env file, so you "
                 "do not have to enter them again.",
                 "يحفظ المزوّد والنموذج والمفتاح في ملف ‎.env المستثنى من git كي لا تعيد "
                 "إدخالها."),
    },
    "strict": {
        "group": ("4. Precision", "4. الدقة"),
        "label": ("Strict mode (confirmed findings only)", "الوضع الصارم (المؤكَّد فقط)"),
        "help": ("Counts a finding only when independent evidence supports it: user input "
                 "was traced to the line, the AI review confirmed it, you confirmed it, or "
                 "(for weaknesses that need no data flow, such as a weak algorithm) two "
                 "engines agree. Everything else is kept under 'Needs review'.",
                 "يحتسب النتيجة فقط إن دعمها دليل مستقل: تتبّع مدخلات المستخدم حتى السطر، "
                 "أو تأكيد مراجعة الذكاء الاصطناعي، أو تأكيدك أنت، أو (للثغرات التي لا تحتاج "
                 "تدفق بيانات مثل خوارزمية ضعيفة) اتفاق محركين. الباقي يُنقل إلى «تحتاج "
                 "مراجعة»."),
    },
    "skip_tests": {
        "group": ("4. Precision", "4. الدقة"),
        "label": ("Skip test code", "تجاوز كود الاختبارات"),
        "help": ("Do not scan tests/, test_*.py, *.spec.js and similar. When they are "
                 "scanned, findings in test code get a lower confidence and are never "
                 "confirmed automatically.",
                 "لا يفحص tests/ و test_*.py و ‎*.spec.js وما يشبهها. وإن فُحصت فنتائجها "
                 "تأخذ ثقة أقل ولا تُؤكَّد تلقائياً."),
    },
    "use_feedback": {
        "group": ("4. Precision", "4. الدقة"),
        "label": ("Apply my earlier reviews", "طبّق مراجعاتي السابقة"),
        "help": ("Findings you dismissed stay dismissed, findings you confirmed stay "
                 "confirmed, and each rule's confidence follows its record in your reviews "
                 "(a rule with repeated false positives is quarantined). Switch off to see "
                 "the raw result.",
                 "ما رفضتَه يبقى مرفوضاً وما أكّدتَه يبقى مؤكَّداً، وثقة كل قاعدة تتبع سجلّها "
                 "في مراجعاتك (القاعدة المتكررة الإنذارات الكاذبة تُحجر). عطّله لترى النتيجة "
                 "الخام."),
    },
    "save_scan": {
        "group": ("5. Output", "5. المخرجات"),
        "label": ("Save this scan in History", "احفظ هذا الفحص في السجل"),
        "help": ("Stores the result in the local database (data/sca.db), so the History tab "
                 "can show how the score changes over time.",
                 "يحفظ النتيجة في قاعدة البيانات المحلية (data/sca.db) ليعرض تبويب السجل "
                 "تغيّر الدرجة مع الزمن."),
    },
    "run": {
        "group": ("5. Output", "5. المخرجات"),
        "label": ("Run scan", "ابدأ الفحص"),
        "help": ("Scans the folder or the app file with the settings above.",
                 "يفحص المجلد أو ملف التطبيق بالإعدادات أعلاه."),
    },
    "lab": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Training lab", "مختبر تدريبي"),
        "help": ("Picks one of the deliberately vulnerable training labs downloaded into the "
                 "infected_project folder (python infected_project/fetch_labs.py). Their "
                 "sources and licences are listed in infected_project/README.md.",
                 "يختار أحد مختبرات التدريب الضعيفة عمداً التي نُزّلت في مجلد infected_project "
                 "(python infected_project/fetch_labs.py). مصادرها ورخصها مذكورة في "
                 "infected_project/README.md."),
    },
    "open_rules": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Open the rules", "افتح القواعد"),
        "help": ("Opens the Rules tab: every rule with its languages, file types and the file "
                 "it is defined in; switch rules on or off, edit any field, write your own and "
                 "try an expression on code.",
                 "يفتح تبويب القواعد: كل قاعدة مع لغاتها وأنواع ملفاتها والملف المعرّفة فيه؛ "
                 "شغّل القواعد أو أوقفها، وعدّل أي حقل، واكتب قاعدتك، وجرّب تعبيراً على كود."),
    },
    "intro": {
        "group": ("5. Output", "5. المخرجات"),
        "label": ("Show the introduction", "اعرض المقدمة"),
        "help": ("Opens again the pages that explain how a scan works, the languages and the "
                 "mechanism.",
                 "يفتح من جديد الصفحات التي تشرح كيف يعمل الفحص واللغات والآلية."),
    },
    "browse_app": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Choose file", "اختيار ملف"),
        "help": ("Choose a source file, a ZIP archive or an Android package on this computer.",
                 "اختر ملف كود مصدري أو أرشيف ZIP أو حزمة أندرويد من الجهاز."),
    },
    "flutter_sample": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Flutter sample", "عيّنة Flutter"),
        "help": ("Scan the deliberately vulnerable Flutter demo app that ships with the tool: "
                 "Dart code, Android manifest, network security config, Gradle, Info.plist "
                 "and pubspec files.",
                 "يفحص تطبيق Flutter التجريبي المليء بالثغرات عمداً والمرفق مع الأداة: كود "
                 "Dart وملف AndroidManifest.xml وإعدادات أمان الشبكة وملفات Gradle و "
                 "Info.plist و pubspec."),
    },
    "app_upload": {
        "group": ("1. Project or app", "1. المشروع أو التطبيق"),
        "label": ("Upload a ZIP, Android package or split APK files",
                  "رفع أرشيف ZIP أو حزمة أندرويد أو ملفات APK مجزّأة"),
        "help": ("Choose one ZIP, APK, AAB, APKS, XAPK or APKM. For separate parts of one Android app, "
                 "select base.apk and its companion APKs together.",
                 "اختر ملف ZIP أو APK أو AAB أو APKS أو XAPK أو APKM. عند رفع أجزاء تطبيق واحد، "
                 "حدد ملف base.apk وملفات APK التابعة له معاً."),
    },
    "use_flutter": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Flutter / Android checks", "فحوص Flutter و Android"),
        "help": ("For Flutter and Android projects and app files: checks the Android "
                 "manifest, the network security config, the Gradle release settings, the "
                 "app signature, the iOS Info.plist, the Flutter build (debug build, "
                 "obfuscation, debug symbols) and the pub dependencies against known "
                 "advisories. Off: a source project also loses its app panel and its APIs and "
                 "keys inventory; an app file keeps them.",
                 "لمشاريع Flutter و Android ولملفات التطبيقات: يفحص ملف AndroidManifest.xml "
                 "وإعدادات أمان الشبكة وإعدادات نسخة الإصدار في Gradle وتوقيع التطبيق وملف "
                 "Info.plist في iOS وبناء Flutter (نسخة التصحيح والتمويه ورموز التصحيح) "
                 "واعتماديات pub مقابل الثغرات المعروفة. عند إيقافه يفقد المشروع المصدري أيضاً "
                 "قسم التطبيق وجرد واجهات API والمفاتيح، أما ملف التطبيق فيبقيان له."),
    },
    "apk_tools": {
        "group": ("2. Static engines", "2. المحركات الستاتيكية"),
        "label": ("Decompile and verify app files (jadx, apksigner)",
                  "فك ترجمة ملفات التطبيق والتحقق منها (jadx و apksigner)"),
        "help": ("Optional, for app files only. jadx turns the app's own Java and Kotlin "
                 "classes back into Java so that the rules can read them, and apksigner "
                 "checks the signature cryptographically. Each tool runs only if it is "
                 "installed; jadx can take a minute on a large app.",
                 "اختياري، لملفات التطبيقات فقط. تعيد أداة jadx أصناف Java و Kotlin الخاصة "
                 "بالتطبيق إلى كود Java لتقرأها القواعد، وتتحقق أداة apksigner من التوقيع "
                 "تشفيرياً. لا تعمل كل أداة إلا إن كانت منصَّبة، وقد تستغرق jadx دقيقة مع "
                 "تطبيق كبير."),
    },
}

TABS: List[Tuple[str, str, str, str]] = [
    ("New scan", "فحص جديد",
     "Choose what to analyze: type a path, choose a Folder… or an App file…, press Upload, "
     "or drop an APK, AAB or project ZIP on the page (several APKs together are read as one "
     "split app). The stack of the project (Laravel, Next.js, Express, Django, Android, "
     "Flutter ...) is recognised from its manifests and file names before the scan. All "
     "settings are in one collapsible Scan settings panel, each with its help; Analyze shows "
     "the progress with the step log. Samples and training labs are under Try it on a sample.",
     "اختر ما تريد تحليله: اكتب المسار، أو اختر مجلد… أو ملف تطبيق…، أو اضغط رفع، أو اسحب "
     "ملف APK أو AAB أو ZIP لمشروع وأفلته على الصفحة (عدة ملفات APK معاً تُقرأ كتطبيق مجزّأ "
     "واحد). ويُعرف نوع المشروع (Laravel و Next.js و Express و Django و Android و Flutter ...) "
     "من ملفات الإعداد وأسماء الملفات قبل الفحص. كل الإعدادات في لوحة واحدة قابلة للطي اسمها "
     "إعدادات الفحص، ومع كل إعداد شرحه؛ وزر حلّل يعرض التقدّم مع سجل الخطوات. والعيّنات "
     "ومختبرات التدريب تحت جرّبه على عيّنة."),
    ("Results", "النتائج",
     "One scan in tabs. Overview: score and grade, findings per severity and per OWASP "
     "category, the most affected files, Rules that found something (every rule that fired, "
     "with its count, a link to the rule and to its findings), languages, engines and the "
     "scan log. Findings: list and detail side by side, with the code, why it was (or was "
     "not) confirmed, the explanation, the fix and the AI review; the rule ids are links to "
     "the rules; two buttons teach the tool: Real weakness / False alarm. APIs & keys: "
     "every address, server, network call, configuration value and key with its places and "
     "warnings; each key shows the rules that detected it, where it is, its danger (0-10, "
     "level and kinds of damage) and its live test. Test all keys, after a consent dialog, "
     "gives every key a result: a key of a known service (OpenAI, Anthropic, Groq, Gemini, "
     "Google, GitHub, Stripe, AWS ...) gets one read-only request to that service, a key no "
     "request can test (a password, a private key, a webhook) is assessed from what and "
     "where it is. It also checks every Firebase resource found (database, storage, "
     "Firestore) with an anonymous read-only request: no authentication required means open "
     "and critical, authentication required means protected. Every check only reads; "
     "nothing is changed or deleted. The results are kept with the scan and go into the "
     "reports. App: the "
     "facts of a Flutter or Android app. Files (Decoded files for an app package), Runtime, "
     "and Reports (HTML, PDF, JSON, SARIF).",
     "الفحص الواحد في تبويبات. نظرة عامة: الدرجة والتقدير، والنتائج حسب الخطورة وفئات OWASP، "
     "وأكثر الملفات إصابة، والقواعد التي اكتشفت شيئاً (كل قاعدة أبلغت عن نتيجة مع عددها ورابط "
     "إليها وإلى نتائجها)، واللغات، والمحركات، وسجل الفحص. النتائج: القائمة والتفاصيل جنباً "
     "إلى جنب، مع الكود وسبب تأكيد النتيجة أو عدمه والشرح والإصلاح ومراجعة الذكاء الاصطناعي، "
     "ومعرّفات القواعد روابط إليها، وزرّان يعلّمان الأداة: ثغرة حقيقية / إنذار كاذب. الواجهات "
     "والمفاتيح: كل عنوان وخادم واستدعاء وإعداد ومفتاح مع مواضعه وتنبيهاته؛ ولكل مفتاح القواعد "
     "التي اكتشفته وموضعه وخطورته (من 0 إلى 10 مع المستوى وأنواع الضرر) واختباره الحي. وزر "
     "اختبر كل المفاتيح، بعد نافذة موافقة، يعطي كل مفتاح نتيجة: مفتاح الخدمة المعروفة (OpenAI "
     "و Anthropic و Groq و Gemini و Google و GitHub و Stripe و AWS ...) يُرسل إلى خدمته بطلب قراءة "
     "واحد، والمفتاح الذي لا يمكن اختباره بطلب (كلمة مرور أو مفتاح خاص أو webhook) يُقيَّم بحسب "
     "نوعه ومكانه. ويفحص أيضاً كل مورد Firebase اكتُشف (قاعدة البيانات والتخزين و Firestore) بطلب "
     "قراءة مجهول: الوصول دون مصادقة يعني أنه مكشوف وخطير (حرج)، والمصادقة المطلوبة تعني أنه "
     "محمي. كل الفحوص للقراءة فقط، دون أي تعديل أو حذف. وتُحفظ النتائج مع الفحص وتدخل في "
     "التقارير. التطبيق: حقائق تطبيق Flutter أو "
     "Android. ثم الملفات (أو الملفات المفكوكة لحزمة تطبيق)، والتشغيل، والتقارير (HTML و PDF "
     "و JSON و SARIF)."),
    ("Rules", "القواعد",
     "The rule library: search, filter by language, origin and state, switch on or off, "
     "import and export. The guided editor writes a rule in five steps: what it finds; the "
     "pattern, in a coloured field that explains each part, with snippet buttons, From an "
     "example… (a pattern built from an example line) and Ready patterns; vulnerable and "
     "safe example lines tested as you type, and Run it on the open scan; the texts the user "
     "reads; and Check the rule (the full check) before saving. Regex help shows the whole "
     "regular-expression syntax, recipes and good practice.",
     "مكتبة القواعد: بحث وفلترة حسب اللغة والمصدر والحالة، وتفعيل وتعطيل، واستيراد وتصدير. "
     "ويكتب المحرّر الموجَّه القاعدة في خمس خطوات: ماذا تجد؛ ثم النمط في حقل ملوَّن يشرح كل "
     "جزء منه، مع أزرار لمقاطع جاهزة، وزر من مثال… (نمط يُبنى من سطر مثال)، وأنماط جاهزة؛ ثم "
     "أسطر مصابة وآمنة تُختبر أثناء الكتابة، وزر شغّلها على الفحص المفتوح؛ ثم النصوص التي "
     "يقرؤها المستخدم؛ ثم افحص القاعدة (الفحص الكامل) قبل الحفظ. وزر مساعدة التعابير النمطية "
     "يعرض صيغة التعابير النمطية كاملة مع وصفات ونصائح."),
    ("AI Lab", "مختبر الذكاء الاصطناعي",
     "Auditor: the AI gets the scan report and the analyzer's tools (overview, findings, "
     "files, code search, the API inventory, app facts, regex tests, rule checks and "
     "proposals); setting verdicts, adding findings and turning on rules that pass every "
     "check each need your permission. Learning: proposed rules with their automatic checks "
     "wait for your approval; learn from the open scan, from your reviews or for coverage "
     "gaps; a coverage heat map of rules per language and weakness. AI provider: the "
     "provider, address, model and key, saved and tested.",
     "المدقّق: يأخذ الذكاء الاصطناعي تقرير الفحص وأدوات المحلّل (نظرة عامة، والنتائج، والملفات، "
     "والبحث في الكود، وجرد الواجهات والمفاتيح، وحقائق التطبيق، وتجربة التعابير، وفحص القواعد "
     "واقتراحها)؛ وتعيين الأحكام وإضافة النتائج وتفعيل القواعد التي تجتاز كل الفحوص يحتاج "
     "كلٌّ منها إذنك. التعلّم: القواعد المقترحة مع فحوصها الآلية تنتظر موافقتك؛ تعلّم من الفحص "
     "المفتوح أو من مراجعاتك أو لسدّ فجوات التغطية؛ وخريطة حرارية للتغطية لكل لغة وثغرة. مزوّد "
     "الذكاء الاصطناعي: المزوّد والعنوان والنموذج والمفتاح، مع الحفظ والاختبار."),
    ("History", "السجل",
     "Saved scans with search, the score trend of each project, and delete; any saved scan "
     "can be opened again.",
     "الفحوص المحفوظة مع البحث، وتطوّر الدرجة لكل مشروع، والحذف؛ ويمكن فتح أي فحص محفوظ."),
    ("Guide", "الدليل",
     "This page: how to use the tool, what every setting does, how to write rules, Flutter "
     "and APK, the diagrams with their explanation, the command line, the references and the "
     "limits, and the documents of the repository.",
     "هذه الصفحة: طريقة الاستخدام، ووظيفة كل إعداد، وكتابة القواعد، و Flutter و APK، والمخططات "
     "مع شرحها، وسطر الأوامر، والمراجع والحدود، ووثائق المستودع."),
    ("Classic dashboard", "الواجهة الكلاسيكية",
     "python -m sca ui --classic starts the previous Streamlit dashboard (port 8501). Its "
     "tabs Dashboard, Findings, Rules, Learning, Reports, History and Guide do the same work "
     "as the pages above.",
     "الأمر python -m sca ui --classic يشغّل لوحة Streamlit السابقة (المنفذ 8501). وتبويباتها "
     "اللوحة والنتائج والقواعد والتعلّم والتقارير والسجل والتعليمات تؤدي عمل الصفحات أعلاه."),
]

QUICK_START: List[Tuple[str, str]] = [
    ("**Choose the project.** On *New scan*, type a path, choose a *Folder…* or an *App "
     "file…*, press *Upload*, or drop an APK, AAB or project ZIP on the page. Several APKs "
     "together are read as one split app. The recognised stack (Laravel, Next.js, Android "
     "...) appears before the scan. Samples and training labs are under *Try it on a sample*.",
     "**اختر المشروع.** في صفحة *فحص جديد* اكتب المسار أو اختر *مجلد…* أو *ملف تطبيق…* أو "
     "اضغط *رفع*، أو اسحب ملف APK أو AAB أو ZIP لمشروع وأفلته على الصفحة. عدة ملفات APK معاً "
     "تُقرأ كتطبيق مجزّأ واحد. ويظهر نوع المشروع (Laravel أو Next.js أو Android ...) قبل الفحص. "
     "والعيّنات ومختبرات التدريب تحت *جرّبه على عيّنة*."),
    ("**Choose the engines.** The defaults are right for a first scan. *Scan settings* opens "
     "every option with the text that explains it.",
     "**اختر المحركات.** الإعدادات الافتراضية مناسبة لأول فحص. *إعدادات الفحص* تفتح كل خيار "
     "مع النص الذي يشرحه."),
    ("**Optional: connect the AI.** On *AI Lab → AI provider* pick a provider, paste the API "
     "key, choose a model and press *Save and test*. With Ollama no key is needed and nothing "
     "leaves your computer.",
     "**اختياري: اربط الذكاء الاصطناعي.** في *مختبر الذكاء الاصطناعي ← مزوّد الذكاء الاصطناعي* "
     "اختر المزوّد والصق المفتاح واختر النموذج ثم اضغط *حفظ واختبار*. مع Ollama لا تحتاج "
     "مفتاحاً ولا يخرج شيء من حاسوبك."),
    ("**Press Analyze.** The progress shows each step. The result opens on *Overview* with the "
     "score; *Findings* shows each issue with its code, explanation and fix.",
     "**اضغط حلّل.** يظهر التقدّم خطوةً خطوة. وتفتح النتيجة على *نظرة عامة* مع الدرجة، "
     "وتبويب *النتائج* يعرض كل مشكلة مع كودها وشرحها وإصلاحها."),
    ("**Review.** On each finding press *Real weakness* or *False alarm*. The tool remembers "
     "it and adjusts the rule that produced the finding.",
     "**راجع.** في كل نتيجة اضغط *ثغرة حقيقية* أو *إنذار كاذب*. الأداة تتذكر ذلك وتعدّل "
     "ثقة القاعدة التي أنتجت النتيجة."),
    ("**Teach.** In *AI Lab → Learning* press *Learn from this scan* (after a scan with AI "
     "review and Deep scan). Read each proposed rule and approve or reject it. The *Auditor* "
     "lets the AI check the scan with the analyzer's tools; it changes verdicts, adds "
     "findings or turns on rules only with your permission.",
     "**علّم الأداة.** في *مختبر الذكاء الاصطناعي ← التعلّم* اضغط *تعلّم من هذا الفحص* (بعد فحص "
     "مع مراجعة الذكاء الاصطناعي والفحص العميق). اقرأ كل قاعدة مقترحة ثم وافق أو ارفض. "
     "و*المدقّق* يجعل الذكاء الاصطناعي يفحص النتيجة بأدوات المحلّل، ولا يغيّر الأحكام ولا يضيف "
     "نتائج ولا يفعّل قواعد إلا بإذنك."),
    ("**Control the rules.** On the *Rules* page switch rules on or off, edit them, or write "
     "your own with the guided editor; *Regex help* explains the syntax.",
     "**تحكّم بالقواعد.** في صفحة *القواعد* فعّل أو عطّل أو عدّل، أو اكتب قاعدتك بالمحرّر "
     "الموجَّه؛ و*مساعدة التعابير النمطية* تشرح الصيغة."),
    ("**Download the report** from the *Reports* tab of the result and follow the score in "
     "*History*.",
     "**نزّل التقرير** من تبويب *التقارير* في النتيجة وتابع الدرجة في *السجل*."),
]

# image base name in docs/images ("<name>.png" English, "<name>.ar.png" Arabic); the images
# are drawn by tools/build_diagrams.py
DIAGRAMS: List[Dict[str, str]] = [
    {"name": "overview",
     "title_en": "1. The whole project on one page",
     "title_ar": "1. المشروع كله في صفحة واحدة",
     "text_en": "Read it from top to bottom. The **ways in** are the web interface (React: "
                "New scan, Results, Rules, AI Lab, History and Guide, in English and Arabic, "
                "light and dark), the command line and the classic Streamlit dashboard. The "
                "web interface talks to the **local web server and its JSON API** (sca/web), "
                "which listens on 127.0.0.1 only, checks a token, the Host and the Origin of "
                "every request, and runs scans, key tests, learning and the AI audit as "
                "background jobs. The middle row is the analysis: the **stack is recognised** "
                "(Android, Kotlin, Flutter, APK/AAB, Next.js, Express, Laravel, Django ...), "
                "the **pipeline** runs the rules, the secrets engine (known key formats, rules "
                "and entropy), input tracing, the Python AST engine and the app checks, and "
                "**Keys and APIs** lists every key and address, tests each key read-only when "
                "you ask and gives it a danger from 0 to 10 and its kinds of damage, kept with "
                "the scan. Below, the optional **AI** reviews findings, runs the deep scan, "
                "audits the scan with the analyzer's tools and writes rules that must pass "
                "every check, while **your reviews** (Real weakness / False alarm) are "
                "remembered for later scans, set the confidence of each rule, and new rules "
                "wait for your approval. Everything ends in the **results**: grade and score, "
                "OWASP Top 10, Mobile Top 10 and MASVS, the reports (HTML, PDF, SARIF, JSON) "
                "and the history (SQLite), which also keeps the key test results.",
     "text_ar": "يُقرأ من الأعلى إلى الأسفل. **طرق الاستخدام** هي واجهة الويب (React: فحص جديد "
                "والنتائج والقواعد ومختبر الذكاء الاصطناعي والسجل والدليل، بالعربية والإنجليزية، "
                "بمظهر فاتح وداكن)، وسطر الأوامر، والواجهة الكلاسيكية Streamlit. وتتصل واجهة الويب "
                "**بالخادم المحلي وواجهته JSON** (sca/web) الذي يستمع على 127.0.0.1 فقط، ويفحص "
                "الرمز وترويستي Host و Origin في كل طلب، ويشغّل الفحص واختبار المفاتيح والتعلّم "
                "وتدقيق الذكاء الاصطناعي مهاماً في الخلفية. والصف الأوسط هو التحليل: **التعرّف على "
                "التقنيات** (Android و Kotlin و Flutter و APK/AAB و Next.js و Express و Laravel و "
                "Django ...)، و**مسار الفحص** الذي يشغّل القواعد ومحرك الأسرار (صيغ المفاتيح "
                "المعروفة والقواعد والعشوائية) وتتبّع المدخلات ومحرك بايثون وفحوص التطبيقات، "
                "و**المفاتيح والواجهات**: جرد كل مفتاح وعنوان، واختبار كل مفتاح بطلب قراءة فقط "
                "عندما تطلب، وخطورة من 0 إلى 10 مع أنواع الضرر، محفوظة مع الفحص. وتحته **الذكاء "
                "الاصطناعي** الاختياري: يراجع النتائج ويجري الفحص العميق ويدقق الفحص بأدوات المحلّل "
                "ويكتب قواعد يجب أن تجتاز كل الفحوص، و**مراجعاتك** (ثغرة حقيقية / إنذار كاذب) "
                "تُتذكّر في الفحوص القادمة وتحدد ثقة كل قاعدة، والقواعد الجديدة تنتظر موافقتك. "
                "وينتهي كل شيء في **النتائج**: التقدير والدرجة، و OWASP Top 10 و Mobile Top 10 و "
                "MASVS، والتقارير (HTML و PDF و SARIF و JSON)، والسجل (SQLite) الذي يحفظ أيضاً "
                "نتائج اختبار المفاتيح."},
    {"name": "usage",
     "title_en": "2. How to use it, step by step",
     "title_ar": "2. خطوات الاستخدام",
     "text_en": "The path of a user in eight steps. **1. Start**: python -m sca ui (or run.bat "
                "/ run.sh) opens the browser. **2. Choose** a project folder, an APK or AAB, a "
                "ZIP, or drop the files on the page; the stack is recognised at once. **3. "
                "Analyze**: one button, the settings are optional; the progress is shown step "
                "by step and your code is never run. **4. Read the findings**, the highest "
                "risk first, with the code, why it matters and the fix, and mark each one "
                "*Real weakness* or *False alarm*. **5. Test the keys**: one button, after "
                "your consent; does each key work, how dangerous is it, what damage can it "
                "do, kept with the scan. **6. Ask the AI auditor**: it reads the report and "
                "the code, checks findings and proposes rules. **7. Approve the new rules** "
                "on the Rules page or in AI Lab → Learning. **8. Share the report**: HTML, "
                "PDF, SARIF for GitHub, JSON. Steps 5 to 7 are optional, and 6 and 7 need an "
                "AI provider (AI Lab → AI provider, an API key or a local Ollama model). The "
                "next scan is better than the previous one, because the approved rules are "
                "active and your reviews are remembered.",
     "text_ar": "مسار المستخدم في ثماني خطوات. **1. التشغيل**: الأمر python -m sca ui (أو run.bat "
                "أو run.sh) يفتح المتصفح. **2. اختر** مجلد مشروع أو ملف APK أو AAB أو ZIP، أو أفلت "
                "الملفات على الصفحة؛ ويُعرف نوع المشروع مباشرة. **3. حلّل**: زر واحد، والإعدادات "
                "اختيارية؛ يظهر التقدّم خطوة بخطوة، ولا يُنفَّذ كودك أبداً. **4. اقرأ النتائج**، "
                "الأخطر أولاً، مع الكود وسبب الخطورة والإصلاح، وعلّم كل نتيجة *ثغرة حقيقية* أو "
                "*إنذار كاذب*. **5. اختبر المفاتيح**: زر واحد بعد موافقتك؛ هل يعمل كل مفتاح، وما "
                "خطورته، وما الضرر الذي يسببه، ويُحفظ ذلك مع الفحص. **6. اسأل المدقّق الذكي**: "
                "يقرأ التقرير والكود ويتحقق من النتائج ويقترح قواعد. **7. وافق على القواعد "
                "الجديدة** في صفحة القواعد أو في مختبر الذكاء الاصطناعي ← التعلّم. **8. شارك "
                "التقرير**: HTML و PDF و SARIF لـ GitHub و JSON. الخطوات من 5 إلى 7 اختيارية، "
                "والخطوتان 6 و 7 تحتاجان مزوّد ذكاء اصطناعي (مختبر الذكاء الاصطناعي ← مزوّد الذكاء "
                "الاصطناعي، بمفتاح API أو بنموذج Ollama محلي). والفحص التالي أفضل من السابق، لأن "
                "القواعد المصادَق عليها فعّالة ومراجعاتك محفوظة."},
    {"name": "pipeline",
     "title_en": "3. Every stage of a scan",
     "title_ar": "3. كل مراحل الفحص",
     "text_en": "The stages of one scan, in order. **0. Recognise** the stack from manifests "
                "and file names (package.json, composer.json, build.gradle, pubspec.yaml, "
                "requirements.txt ...). **1. Collect** the files of the code languages and "
                "file types the tool reads (os.walk and an extension map); an APK or AAB is "
                "decoded instead into virtual files: DEX strings, resources and the strings "
                "of the compiled Dart code. **2. Detect**, side by side: the secrets engine "
                "(known formats, secret rules, Shannon entropy), the pattern rules (YAML and "
                "regular expressions) and the Python taint analysis (the ast module); the "
                "structural app checks (manifest, network security config, Gradle, signing, "
                "Info.plist, pubspec); and the optional tools Bandit, Opengrep/Semgrep and "
                "Gitleaks. **3. Refine**: input tracing for Express, Next.js, Laravel, Android "
                "intents and Ktor, and the confidence of each rule from your reviews. **4. "
                "Merge** into one finding per weakness (noisy-OR) with its CWE, OWASP category "
                "and MASVS group; **5. ML**: a classifier (TF-IDF and logistic regression) "
                "gives a second opinion on each finding; **6. AI**: the optional review and "
                "deep scan. **7. Assess**: confirmed or probable, a risk from 0 to 10 per "
                "finding, a project score and a grade A-F; **8. Keys**: the inventory of keys "
                "and addresses, the danger of each key, and the live test when you ask for "
                "it. Use it to answer 'what happens, and in which order?'.",
     "text_ar": "مراحل الفحص الواحد بالترتيب. **0. التعرّف** على التقنيات من ملفات التعريف وأسماء "
                "الملفات (package.json و composer.json و build.gradle و pubspec.yaml و "
                "requirements.txt ...). **1. الجمع**: ملفات لغات الكود وأنواع الملفات التي تقرؤها "
                "الأداة (os.walk وجدول الامتدادات)؛ أما حزمة APK أو AAB فتُفكّ إلى ملفات افتراضية: "
                "نصوص DEX والموارد ونصوص كود Dart المترجم. **2. الاكتشاف** جنباً إلى جنب: محرك "
                "الأسرار (الصيغ المعروفة وقواعد الأسرار وإنتروبيا شانون)، وقواعد الأنماط (YAML "
                "والتعابير النمطية)، وتتبّع التلوّث في بايثون (مكتبة ast)؛ وفحوص التطبيقات البنيوية "
                "(manifest وإعدادات أمان الشبكة و Gradle والتوقيع و Info.plist و pubspec)؛ والأدوات "
                "الاختيارية Bandit و Opengrep/Semgrep و Gitleaks. **3. التنقيح**: تتبّع المدخلات "
                "في Express و Next.js و Laravel و Intents في Android و Ktor، وثقة كل قاعدة من "
                "مراجعاتك. **4. الدمج** في نتيجة واحدة لكل ثغرة (Noisy-OR) مع CWE وفئة OWASP "
                "ومجموعة MASVS؛ **5. التعلّم الآلي**: مصنّف (TF-IDF والانحدار اللوجستي) يعطي رأياً "
                "ثانياً لكل نتيجة؛ **6. الذكاء الاصطناعي**: المراجعة والفحص العميق الاختياريان. "
                "**7. التقييم**: مؤكَّدة أو محتملة، وخطورة من 0 إلى 10 لكل نتيجة، ودرجة للمشروع "
                "وتقدير من A إلى F؛ **8. المفاتيح**: جرد المفاتيح والعناوين، وخطورة كل مفتاح، "
                "والاختبار الحي عندما تطلبه. استخدمه للإجابة عن سؤال: ماذا يحدث، وبأي ترتيب؟"},
    {"name": "taint",
     "title_en": "4. Taint analysis: following user input",
     "title_ar": "4. تتبّع التلوّث: ملاحقة مدخلات المستخدم",
     "text_en": "A value that comes from outside (a **source**: req.query and req.body in "
                "Express, searchParams and context.query in Next.js, $request->input() and "
                "$_GET in Laravel and PHP, getStringExtra, intent.data and call.parameters in "
                "Android and Ktor) is marked as tainted. The mark **propagates** through "
                "assignments, string templates (\"$x\", `${x}`) and concatenation; in Python "
                "the AST engine also follows it across functions with function summaries. A "
                "**sanitizer** (intval, escapeshellarg, a parameterized query with ?, "
                "toIntOrNull ...) removes it; without one the value stays tainted. If a "
                "tainted value reaches a **sink** (an SQL query, a shell command, a file path, "
                "a redirect, HTML output, WebView.loadUrl), the finding is traced and can be "
                "confirmed: a vulnerability with evidence, not a guess.",
     "text_ar": "القيمة القادمة من الخارج (**مصدر** مثل req.query و req.body في Express، و "
                "searchParams و context.query في Next.js، و $request->input() و $_GET في Laravel "
                "و PHP، و getStringExtra و intent.data و call.parameters في Android و Ktor) "
                "تُعلَّم بأنها ملوّثة. العلامة **تنتشر** عبر الإسناد وقوالب النصوص (\"$x\" و "
                "`${x}`) والدمج، وفي بايثون يتتبعها محرك AST أيضاً عبر الدوال بملخصات الدوال. "
                "و**المعقِّم** (intval و escapeshellarg والاستعلام بالمعاملات ? و toIntOrNull ...) "
                "يزيلها، ودونه تبقى القيمة ملوّثة. إن وصلت قيمة ملوّثة إلى **مصبّ** (استعلام SQL "
                "أو أمر نظام أو مسار ملف أو تحويل أو مخرجات HTML أو WebView.loadUrl) فالنتيجة "
                "متتبَّعة ويمكن تأكيدها: ثغرة بدليل وليست تخميناً."},
    {"name": "finding-status",
     "title_en": "5. How a finding is decided",
     "title_ar": "5. كيف تُحسم النتيجة",
     "text_en": "This is how false alarms are kept down. A finding comes from one or more "
                "rules and engines. It is **confirmed** only with independent evidence: user "
                "input traced to the sink, or, for weaknesses that are the line itself (weak "
                "cryptography, a hard-coded key), two engines or one rule with high "
                "confidence; your review or a confident AI review also confirms it. Otherwise "
                "it is **probable**: a pattern without proof of a path, which strict mode "
                "moves to *Needs review* (out of the score). **Your review** then decides: "
                "*Real weakness* keeps it and raises the confidence of its rule, *False alarm* "
                "dismisses it in later scans too. The optional **AI review** answers true, "
                "false or uncertain, with a reason. Finally each open finding gets a risk from "
                "0 to 10, and the project a score from 0 to 100 and a grade A-F.",
     "text_ar": "هكذا تُقلَّل الإنذارات الكاذبة. النتيجة تأتي من قاعدة أو محرك أو أكثر. ولا تصبح "
                "**مؤكَّدة** إلا بدليل مستقل: مدخلات المستخدم متتبَّعة إلى المصبّ، أو، في الثغرات "
                "التي هي صفة في السطر نفسه (تشفير ضعيف أو مفتاح مكتوب)، اتفاق محركين أو قاعدة "
                "واحدة بثقة عالية؛ ومراجعتك أو مراجعة الذكاء الاصطناعي الواثقة تؤكدها أيضاً. وإلا "
                "فهي **محتملة**: نمط دون إثبات مسار، وفي الوضع الصارم تُنقل إلى *تحتاج مراجعة* "
                "ولا تدخل في الدرجة. ثم **مراجعتك** تحسم: *ثغرة حقيقية* تبقيها وترفع ثقة قاعدتها، "
                "و*إنذار كاذب* يستبعدها في الفحوص القادمة أيضاً. و**مراجعة الذكاء الاصطناعي** "
                "الاختيارية تجيب: حقيقية أو كاذبة أو غير مؤكدة، مع السبب. وأخيراً تأخذ كل نتيجة "
                "مفتوحة خطورة من 0 إلى 10، ويأخذ المشروع درجة من 0 إلى 100 وتقديراً من A إلى F."},
    {"name": "learning-loop",
     "title_en": "6. The learning loop",
     "title_ar": "6. حلقة التعلّم",
     "text_en": "How a discovery becomes a permanent rule. Three inputs: the **AI deep scan "
                "or the AI auditor** finds what no rule reported, **your reviews** turn false "
                "alarms into exclusions, and **coverage gaps** (a language with no rule for a "
                "weakness) ask for a first rule. The model writes a **candidate rule** as JSON "
                "(pattern, examples, CWE, evidence line). Nine **automatic checks** test it: "
                "schema, compiles, fast (in a sandbox), specific, matches the evidence, passes "
                "its own examples, silent on clean code, small blast radius, novelty. A rule "
                "that fails gets the reasons back once for a correction and is then **rejected "
                "automatically**; a rule that passes **waits for you** in AI Lab → Learning "
                "(Approve / Reject). An **active rule** finds the weakness statically from the "
                "next scan, with no AI needed; it starts on probation with a modest "
                "confidence, and your later reviews raise it or quarantine it.",
     "text_ar": "كيف يصبح الاكتشاف قاعدة دائمة. ثلاثة مداخل: **الفحص العميق أو المدقّق الذكي** "
                "يجد ما لم تبلّغ عنه أي قاعدة، و**مراجعاتك** تجعل الإنذارات الكاذبة استثناءات، "
                "و**ثغرات التغطية** (لغة بلا قاعدة لنوع ثغرة) تطلب قاعدة أولى. يكتب النموذج "
                "**قاعدة مرشّحة** بصيغة JSON (النمط والأمثلة و CWE وسطر الدليل)، وتختبرها تسعة "
                "**فحوص آلية**: البنية، والترجمة، والسرعة (في عملية معزولة)، والتحديد، ومطابقة "
                "الدليل، والنجاح في أمثلتها، والصمت على الكود النظيف، ومدى الأثر، والجِدّة. "
                "القاعدة الفاشلة تُعاد أسبابها إلى النموذج مرة واحدة للتصحيح ثم **تُرفض آلياً**، "
                "والناجحة **تنتظرك** في مختبر الذكاء الاصطناعي ← التعلّم (موافقة / رفض). و**القاعدة "
                "الفعّالة** تكتشف الثغرة ستاتيكياً من الفحص القادم دون ذكاء اصطناعي، وتبدأ تحت "
                "التجربة بثقة متواضعة، ثم ترفعها مراجعاتك اللاحقة أو تحجرها."},
    {"name": "rules",
     "title_en": "7. Where rules come from and how you control them",
     "title_ar": "7. مصادر القواعد وكيف تتحكم بها",
     "text_en": "Three groups feed one rule set: **built-in** rules written with the tool "
                "(web, Android, Kotlin, Flutter, Laravel, Express, Next.js and the keys of AI "
                "providers), **imported** rules converted from Gitleaks, DevSkim, Betterleaks "
                "and CodeQL (with their licences and sources recorded), and **learned and "
                "your own** rules (AI rules you approved, and rules from the guided editor). "
                "Every rule is **vetted**: its vulnerable examples must match and its safe "
                "ones must not, slow patterns are refused, and the DevSkim and Gitleaks "
                "imports were also measured for false alarms on real projects. On the "
                "**Rules** page you switch rules on and off, edit them (a change to a shipped "
                "rule is kept in a separate small file, survives an update and can be "
                "undone) and write new ones, with the coloured pattern and its explanation, "
                "live tests and the regex help; the command line does the same. The **engines "
                "read them**: pattern rules for the languages they name, secret rules on "
                "every file.",
     "text_ar": "ثلاث مجموعات تصبّ في مجموعة قواعد واحدة: قواعد **مدمجة** كُتبت مع الأداة (الويب "
                "و Android و Kotlin و Flutter و Laravel و Express و Next.js ومفاتيح مزوّدي الذكاء "
                "الاصطناعي)، وقواعد **مستوردة** حُوِّلت من Gitleaks و DevSkim و Betterleaks و CodeQL "
                "(مع تسجيل تراخيصها ومصادرها)، وقواعد **متعلَّمة ومن كتابتك** (قواعد الذكاء "
                "الاصطناعي التي وافقت عليها، وقواعد المحرّر الموجَّه). كل قاعدة **تُدقَّق**: أمثلتها "
                "المصابة يجب أن تطابق والآمنة ألّا تطابق، والأنماط البطيئة تُرفض، وقيس استيراد "
                "DevSkim و Gitleaks أيضاً على مشاريع حقيقية لعدّ الإنذارات الكاذبة. وفي صفحة "
                "**القواعد** تفعّل القواعد وتعطّلها، وتعدّلها (تعديل القاعدة المرفقة يُحفظ في ملف صغير "
                "منفصل، فيبقى بعد التحديث ويمكن التراجع عنه)، وتكتب قواعد جديدة، مع النمط الملوَّن "
                "وشرحه والاختبار الحي ومساعدة التعابير النمطية؛ وسطر الأوامر يفعل الشيء نفسه. "
                "و**المحركات تقرؤها**: قواعد الأنماط للغات التي تذكرها، وقواعد الأسرار لكل ملف."},
    {"name": "keys",
     "title_en": "8. Keys: from a string in the app to a kept danger score",
     "title_ar": "8. المفاتيح: من نص في التطبيق إلى درجة خطورة محفوظة",
     "text_en": "What happens to a key. It is **found** by the secrets engine and the key "
                "rules (among them the keys of AI providers such as Groq, OpenRouter, xAI, "
                "DeepSeek or Mistral) in source code, .env files, Android resources, DEX "
                "strings and the strings of compiled Dart code, and the key list shows it "
                "masked. It is **identified**: the provider comes from the format of the value "
                "(gsk_, sk-or-v1-, AIza ...) or, for keys without a prefix, from the name next "
                "to it. With your consent, **Test all keys** sends each key one read-only "
                "request to its provider's own HTTPS address (a model list, the account, the "
                "balance or the token status), follows no redirect and removes the key from "
                "everything it keeps: the key works, works with restrictions, or is rejected. A key that no "
                "request can test (a password, a private key, a webhook that would post a "
                "message) is **assessed** from what it is and where it is. Every key then "
                "gets a **danger** from 0 to 10, a level (critical, high, medium, low, info) "
                "and its kinds of **damage** (costs, data, changes, account, messages, money, "
                "code, infrastructure, identity, privacy, quota), from the severity, what the "
                "provider allows, where the key is (inside an app package anyone can extract, "
                "in source code, only in test code) and the test result. The results are "
                "**kept with the scan**: in the history, on the APIs & keys page and in the "
                "HTML, PDF and JSON reports.",
     "text_ar": "ماذا يحدث للمفتاح. **يُكتشف** بمحرك الأسرار وقواعد المفاتيح (ومنها مفاتيح مزوّدي "
                "الذكاء الاصطناعي مثل Groq و OpenRouter و xAI و DeepSeek و Mistral) في الكود المصدري "
                "وملفات .env وموارد Android ونصوص DEX ونصوص كود Dart المترجم، وتعرضه قائمة المفاتيح "
                "مخفيّاً جزئياً. ثم **يُعرَّف**: المزوّد يُعرف من صيغة القيمة (gsk_ و sk-or-v1- و "
                "AIza ...) أو، للمفاتيح التي بلا بادئة، من الاسم المجاور لها. وبموافقتك يرسل زر "
                "**اختبر كل المفاتيح** كل مفتاح في طلب قراءة واحد إلى عنوان HTTPS الرسمي لمزوّده (قائمة "
                "النماذج أو الحساب أو الرصيد أو حالة الرمز)، دون اتباع أي تحويل، ويُحذف المفتاح من كل ما "
                "يُحفظ من الاختبار: فإما يعمل، أو يعمل بقيود، أو يُرفض. والمفتاح الذي لا يمكن اختباره بطلب "
                "(كلمة مرور أو مفتاح خاص أو webhook يرسل رسالة لو استُدعي) **يُقيَّم** بحسب نوعه "
                "ومكانه. ثم يأخذ كل مفتاح **خطورة** من 0 إلى 10، ومستوى (حرجة أو عالية أو متوسطة أو "
                "منخفضة أو معلومة)، وأنواع **الضرر** (التكاليف والبيانات والتغيير والحساب والرسائل "
                "والمال والكود والبنية التحتية والهوية والخصوصية والحصة)، من الشدة وما يتيحه المزوّد "
                "وموضع المفتاح (داخل حزمة تطبيق يستطيع أي أحد استخراجه منها، أو في الكود المصدري، أو "
                "في كود الاختبار فقط) ونتيجة الاختبار. وتُحفظ النتائج **مع الفحص**: في السجل وفي "
                "صفحة الواجهات والمفاتيح وفي تقارير HTML و PDF و JSON."},
]

REFERENCES: List[Tuple[str, str, str, str]] = [
    ("OWASP Top 10 (2021)", "https://owasp.org/Top10/",
     "The categories used to group findings.", "الفئات المستخدمة لتصنيف النتائج."),
    ("MITRE CWE", "https://cwe.mitre.org/",
     "The identifiers and definitions of weaknesses (CWE-89, CWE-79, ...).",
     "أرقام وتعاريف نقاط الضعف (CWE-89 و CWE-79 ...)."),
    ("SARIF 2.1.0 (OASIS)", "https://www.oasis-open.org/committees/sarif",
     "The exchange format of the SARIF report.", "صيغة تبادل تقرير SARIF."),
    ("Microsoft DevSkim (MIT)", "https://github.com/microsoft/DevSkim",
     "Source of the imported pattern rules.", "مصدر قواعد الأنماط المستوردة."),
    ("Gitleaks (MIT)", "https://github.com/gitleaks/gitleaks",
     "Source of the imported credential formats; also an optional external engine.",
     "مصدر صيغ المفاتيح المستوردة، وهو أيضاً محرك خارجي اختياري."),
    ("OWASP Benchmark", "https://owasp.org/www-project-benchmark/",
     "Public test cases (Java and Python) used for the external evaluation.",
     "حالات اختبار عامة (Java و Python) استُخدمت في التقييم الخارجي."),
    ("Bandit (Apache-2.0)", "https://github.com/PyCQA/bandit",
     "Python security scanner used as an engine and as the baseline of the evaluation.",
     "ماسح أمان بايثون المستخدم كمحرك وكخط أساس في التقييم."),
    ("Opengrep", "https://github.com/opengrep/opengrep",
     "Optional external multi-language engine.", "محرك خارجي اختياري متعدد اللغات."),
    ("Semgrep", "https://github.com/semgrep/semgrep",
     "Optional external multi-language engine.", "محرك خارجي اختياري متعدد اللغات."),
    ("Python ast module", "https://docs.python.org/3/library/ast.html",
     "The syntax tree used by the Python taint engine.",
     "شجرة البنية التي يعتمد عليها محرك بايثون."),
    ("Python re module", "https://docs.python.org/3/library/re.html",
     "The regular-expression syntax of rule patterns.",
     "صيغة التعابير النمطية المستخدمة في القواعد."),
    ("scikit-learn", "https://scikit-learn.org/",
     "TF-IDF and logistic regression of the classifier.",
     "TF-IDF والانحدار اللوجستي للمصنّف."),
    ("React", "https://react.dev/", "The library of the web interface (web/).",
     "مكتبة واجهة الويب (web/)."),
    ("Streamlit", "https://streamlit.io/", "The framework of the classic dashboard (--classic).",
     "إطار عمل الواجهة الكلاسيكية (‎--classic)."),
    ("Ollama", "https://ollama.com", "Runs language models on this computer.",
     "يشغّل النماذج اللغوية على هذا الحاسوب."),
    ("OpenAI API reference", "https://platform.openai.com/docs/api-reference/chat",
     "The chat-completions format spoken by most cloud providers.",
     "صيغة chat-completions التي تتكلمها أغلب الخدمات السحابية."),
    ("Anthropic API", "https://platform.claude.com/docs/en/api/messages",
     "The Messages API used by the Anthropic client.",
     "واجهة Messages التي يستخدمها عميل Anthropic."),
    ("SVG (W3C)", "https://www.w3.org/TR/SVG11/",
     "The diagrams are plain SVG drawn by tools/build_diagrams.py (PNG rendered with a local "
     "Chrome or Edge).",
     "المخططات ملفات SVG عادية يرسمها tools/build_diagrams.py (وتُحوَّل إلى PNG بمتصفح Chrome "
     "أو Edge محلي)."),
    ("Livshits and Lam, Finding Security Vulnerabilities in Java Applications with Static "
     "Analysis (USENIX Security 2005)",
     "https://www.usenix.org/conference/14th-usenix-security-symposium/finding-security-vulnerabilities-java-applications-static",
     "Classic paper on taint analysis.", "بحث مرجعي في تتبّع التلوّث."),
    ("Feng et al., CodeBERT (2020)", "https://arxiv.org/abs/2002.08155",
     "Background for the optional experiment in experiments/train_codebert.py.",
     "خلفية للتجربة الاختيارية في experiments/train_codebert.py."),
    ("OWASP Mobile Top 10 (2024)", "https://owasp.org/www-project-mobile-top-10/",
     "The risk categories (M1 to M10) shown with the findings of a mobile app.",
     "فئات المخاطر (من M1 إلى M10) المعروضة مع نتائج تطبيقات الجوال."),
    ("OWASP MASVS", "https://mas.owasp.org/MASVS/",
     "The groups of the mobile security verification standard (MASVS-STORAGE, "
     "MASVS-NETWORK, ...).",
     "مجموعات معيار التحقق من أمان تطبيقات الجوال (MASVS-STORAGE و MASVS-NETWORK ...)."),
    ("Android network security configuration",
     "https://developer.android.com/privacy-and-security/security-config",
     "Cleartext traffic, trusted certificate authorities and certificate pinning of an app.",
     "حركة HTTP غير المشفّرة وجهات الشهادات الموثوقة وتثبيت الشهادات في التطبيق."),
    ("Android App Links verification",
     "https://developer.android.com/training/app-links/verify-android-applinks",
     "Why a web link that opens the app needs android:autoVerify.",
     "لماذا يحتاج رابط الويب الذي يفتح التطبيق إلى android:autoVerify."),
    ("Flutter: obfuscating Dart code", "https://docs.flutter.dev/deployment/obfuscate",
     "The --obfuscate and --split-debug-info build options.",
     "خيارا البناء ‎--obfuscate و ‎--split-debug-info."),
    ("OSV (Open Source Vulnerabilities)", "https://osv.dev/",
     "The format and source of the known vulnerabilities of pub packages.",
     "صيغة ومصدر الثغرات المعروفة في حزم pub."),
    ("jadx (Apache-2.0)", "https://github.com/skylot/jadx",
     "Optional decompiler of the Java and Kotlin classes of an app.",
     "أداة اختيارية لفك ترجمة أصناف Java و Kotlin في التطبيق."),
    ("apksigner", "https://developer.android.com/tools/apksigner",
     "Optional check of the APK signature (Android SDK build-tools).",
     "تحقق اختياري من توقيع ملف APK (من أدوات build-tools في Android SDK)."),
]

LIMITS: List[Tuple[str, str]] = [
    ("No static analyzer can promise zero false alarms or zero missed vulnerabilities. "
     "Strict mode shows only findings backed by independent evidence, at the cost of moving "
     "the rest to *Needs review*.",
     "لا يستطيع أي محلل ستاتيكي أن يضمن صفر إنذارات كاذبة أو صفر ثغرات فائتة. الوضع الصارم "
     "يعرض فقط ما يدعمه دليل مستقل، وثمن ذلك نقل الباقي إلى *تحتاج مراجعة*."),
    ("AI answers can be wrong. A finding judged false by the AI is kept and labelled, never "
     "deleted, and a rule written by the AI is never active before validation and approval.",
     "أجوبة الذكاء الاصطناعي قد تخطئ. النتيجة التي يحكم بأنها كاذبة تبقى وتُعلَّم ولا "
     "تُحذف، والقاعدة التي يكتبها لا تُفعَّل قبل الفحص الآلي والمصادقة."),
    ("A rule is a regular expression on one line. It cannot see a weakness that spans "
     "several lines or depends on program logic; the Python taint engine and the AI deep "
     "scan cover part of that gap.",
     "القاعدة تعبير نمطي على سطر واحد، فلا ترى ثغرة تمتد على عدة أسطر أو تعتمد على منطق "
     "البرنامج. محرك بايثون والفحص العميق يغطيان جزءاً من هذه الفجوة."),
    ("On the OWASP Benchmark the tool scores +0.44 (Java) and +0.43 (Python) out of 1. "
     "Weaknesses visible on one line are found reliably; injection in Java stays close to "
     "guessing, because there is no real data-flow engine for Java.",
     "على معيار OWASP Benchmark درجة الأداة +0.44 (Java) و +0.43 (Python) من 1. الثغرات الظاهرة "
     "في سطر واحد تُكتشف بثبات، أما الحقن في Java فيبقى قريباً من التخمين لغياب محرك تدفق "
     "بيانات حقيقي لها."),
    ("Imported rules were checked automatically and measured on real code, but were not "
     "each proven against real vulnerabilities. Rules that looked noisy ship switched off.",
     "القواعد المستوردة فُحصت آلياً وقيست على كود حقيقي، لكنها لم تُثبَت واحدةً واحدة على "
     "ثغرات حقيقية. القواعد التي بدت مزعجة تأتي معطَّلة."),
    ("With a cloud AI provider, parts of the code under review are sent to that provider. "
     "Only the secrets the tool detected are masked first.",
     "مع مزوّد سحابي تُرسَل أجزاء من الكود المفحوص إلى ذلك المزوّد. تُحجب أولاً الأسرار التي "
     "اكتشفتها الأداة فقط."),
    ("The security score is a heuristic of this tool and not an official CVSS score.",
     "درجة الأمان مقياس تقريبي خاص بهذه الأداة وليست درجة CVSS رسمية."),
    ("An app file is decoded and read, never installed or run, so what the app does at run "
     "time (code it downloads, answers of its servers) is not seen. A Flutter release build "
     "holds the Dart code as machine code (libapp.so): its strings and build facts are read, "
     "but it cannot be turned back into Dart source, so the Dart rules run only on source "
     "projects and debug builds.",
     "ملف التطبيق يُفكّ ويُقرأ ولا يُثبَّت ولا يُشغَّل أبداً، فلا يُرى ما يفعله التطبيق أثناء "
     "التشغيل (كود يُنزّله أو أجوبة خوادمه). ونسخة الإصدار من Flutter تحمل كود Dart بلغة "
     "الآلة (libapp.so): تُقرأ نصوصها ومعلومات بنائها، لكن لا يمكن إعادتها إلى كود Dart "
     "مصدري، لذلك تعمل قواعد Dart على المشاريع المصدرية ونسخ التصحيح فقط."),
    ("In a release build the versions of the Dart packages are usually not stored, so a "
     "known vulnerability of a package is reported with low confidence there.",
     "نسخة الإصدار لا تحفظ عادةً إصدارات حزم Dart، لذلك يُبلَّغ عن الثغرة المعروفة في حزمة "
     "بثقة منخفضة في هذه الحالة."),
    ("The platform analyses Android (APK, AAB, split APKs, Java, Kotlin, Flutter/Dart) and "
     "the web stacks Node.js/JavaScript/TypeScript, Python and PHP. Files of other languages "
     "(C/C++, C#, Go, Ruby, Rust, Swift ...) are not read; shell scripts and SQL files are "
     "read for secrets only. The recognised stack comes from manifests and file names: it "
     "shows that a framework is present, not which code uses it.",
     "تحلّل المنصة Android (حزم APK و AAB والحزم المجزّأة و Java و Kotlin و Flutter/Dart) "
     "وتقنيات الويب Node.js/JavaScript/TypeScript و Python و PHP. ملفات اللغات الأخرى (C/C++ "
     "و C# و Go و Ruby و Rust و Swift ...) لا تُقرأ، وملفات shell و SQL تُقرأ للأسرار فقط. "
     "ونوع المشروع يُعرف من ملفات الإعداد وأسماء الملفات: يدل على وجود إطار العمل، لا على "
     "الكود الذي يستخدمه."),
    ("The API and key inventory only reads addresses. A key is tested only when you press "
     "Test all keys and confirm the consent dialog; a denied request does not prove that a "
     "key or a database is safe. The danger of a key is an estimate of this tool from the "
     "provider, the place of the key and the test result, not a measured loss.",
     "جرد الواجهات والمفاتيح يقرأ العناوين فقط. ولا يُختبر مفتاح إلا إذا ضغطت اختبر كل المفاتيح "
     "ووافقت في نافذة الموافقة، والطلب المرفوض لا يثبت أن المفتاح أو قاعدة البيانات آمنة. "
     "وخطورة المفتاح تقدير من هذه الأداة بحسب المزوّد وموضع المفتاح ونتيجة الاختبار، وليست "
     "خسارة مقاسة."),
]

CLI: List[Tuple[str, str, str]] = [
    ("python -m sca ui", "Start the web interface (http://127.0.0.1:8765).",
     "تشغيل واجهة الويب (http://127.0.0.1:8765)."),
    ("python -m sca ui --classic", "Start the classic Streamlit dashboard (port 8501).",
     "تشغيل الواجهة الكلاسيكية Streamlit (المنفذ 8501)."),
    ("python -m sca scan PATH", "Scan a folder with the static engines.",
     "فحص مجلد بالمحركات الستاتيكية."),
    ("python -m sca scan PATH --llm --deep --strict", "Add AI review, deep scan, strict mode.",
     "مع مراجعة الذكاء الاصطناعي والفحص العميق والوضع الصارم."),
    ("python -m sca scan app-release.apk --apk-tools",
     "Scan an Android app file (.apk, .aab, .apks, .xapk, .apkm); --apk-tools also uses "
     "jadx and apksigner when they are installed.",
     "فحص ملف تطبيق Android (‎.apk و ‎.aab و ‎.apks و ‎.xapk و ‎.apkm)، والخيار "
     "‎--apk-tools يستخدم jadx و apksigner أيضاً إن كانا منصَّبين."),
    ("python -m sca flutter info PATH",
     "What the tool reads from an app file or a Flutter project: package, build mode, "
     "signing, permissions and components.",
     "ما تقرؤه الأداة من ملف تطبيق أو مشروع Flutter: الحزمة ونوع البناء والتوقيع "
     "والصلاحيات والمكوّنات."),
    ("python -m sca flutter deps PATH",
     "The pub packages of an app or a project, checked against known vulnerabilities.",
     "حزم pub في تطبيق أو مشروع، مع فحصها مقابل الثغرات المعروفة."),
    ("python -m sca flutter decode app-release.apk --out decoded",
     "Write every decoded file of an app (manifest, resources, recovered Dart, strings) "
     "into an empty folder.",
     "كتابة كل ملف مفكوك من التطبيق (ملف AndroidManifest.xml والموارد وكود Dart المستعاد "
     "والنصوص) في مجلد فارغ."),
    ("python -m sca flutter tools", "Which optional mobile tools (jadx, apksigner) are "
     "installed.", "أدوات الجوال الاختيارية المنصَّبة (jadx و apksigner)."),
    ("python -m sca config", "Choose the AI provider and store the key in .env.",
     "اختيار مزوّد الذكاء الاصطناعي وحفظ المفتاح في ‎.env."),
    ("python -m sca learn PATH --rounds 5 --auto-approve",
     "Keep learning rules from a project until a round finds nothing new.",
     "الاستمرار في تعلّم القواعد من مشروع حتى لا تجد جولة شيئاً جديداً."),
    ("python -m sca learn --bootstrap all", "Ask the AI for rules for every coverage gap.",
     "طلب قواعد من الذكاء الاصطناعي لكل فجوات التغطية."),
    ("python -m sca rules list", "Proposed rules waiting for approval.",
     "القواعد المقترحة التي تنتظر المصادقة."),
    ("python -m sca rules approve ID", "Approve a proposed rule.", "المصادقة على قاعدة مقترحة."),
    ("python -m sca rules catalog --lang php", "Every rule for a language.",
     "كل القواعد الخاصة بلغة."),
    ("python -m sca rules show ID", "One rule in full.", "عرض قاعدة كاملة."),
    ("python -m sca rules disable ID", "Switch a rule off (enable = on again).",
     "تعطيل قاعدة (enable لإعادتها)."),
    ("python -m sca rules disable --origin imported --lang html",
     "Switch off every rule that matches the filters.", "تعطيل كل القواعد المطابقة للفلاتر."),
    ("python -m sca rules edit ID --set severity=low --set confidence=0.4",
     "Change fields of a rule.", "تعديل حقول قاعدة."),
    ("python -m sca rules reset ID", "Undo your changes to a shipped rule.",
     "التراجع عن تعديلاتك على قاعدة مرفقة."),
    ("python -m sca rules template > my-rule.yaml", "An empty rule to fill in.",
     "قالب قاعدة فارغ لتملأه."),
    ("python -m sca rules new my-rule.yaml", "Add your own rule from a file.",
     "إضافة قاعدتك من ملف."),
    ("python -m sca rules test ID PATH", "Show the lines a rule marks in a file or folder.",
     "عرض الأسطر التي تعلّمها قاعدة في ملف أو مجلد."),
    ("python -m sca rules export --origin custom -o rules.yaml", "Export your rules.",
     "تصدير قواعدك."),
    ("python -m sca feedback fp ID", "Mark a finding as a false positive (tp = real).",
     "تعليم نتيجة كإنذار كاذب (tp = حقيقية)."),
    ("python -m sca coverage", "Rules per language and weakness.",
     "عدد القواعد لكل لغة وثغرة."),
    ("python -m sca doctor", "Which engines and AI components are available.",
     "المحركات ومكوّنات الذكاء الاصطناعي المتاحة."),
    ("python -m sca history", "Earlier scans.", "الفحوص السابقة."),
]

RULE_GUIDE_EN = """
#### What a rule is

A rule is one regular expression that marks a dangerous line, plus the information shown
with the finding. The engine reads each code line (comments and very long generated lines
are skipped) and reports the line if `pattern` matches and `exclude` does not.

This describes YAML pattern rules, not every analysis engine. A detected setting or
credential format is evidence to review, not proof of exploitation. Read each rule's
scope and limitations. The local API inventory and file preview retain full captured
values and their locations; a runtime-only value is linked to its recorded event unless
a literal source match has been verified.

| Field | Meaning |
|---|---|
| `id` | Unique name, for example `MY-SQLI-001`. |
| `title` | Short description shown in the findings list. |
| `languages` | The languages the rule applies to, or `any`. TypeScript also uses the JavaScript rules, Kotlin the Java rules. |
| `files` | Optional file name patterns (`*.gradle`, `**/web/index.html`): the rule then reads only the files of its languages whose path or name matches one of them. Upper and lower case are the same; a leading `**/` also matches the top folder. |
| `cwe` | The weakness, as a CWE number (`CWE-89` = SQL injection). It decides the explanation, the fix text and the OWASP category. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `confidence` | 0 to 1: how sure the rule is on its own. Start a new rule around 0.5 to 0.6; your reviews move it. |
| `pattern` | Regular expression (Python `re` syntax) that marks a vulnerable line. |
| `exclude` | Optional expression; if it also matches, the line is ignored. This is how a rule is taught about a safe variant. |
| `ignore_case` | Match upper and lower case alike. |
| `near`, `within` | Optional context: the rule fires only if `near` matches a line at most `within` lines above or below. For patterns that are ordinary code on their own. |
| `requires_taint` | `true` = report only when a variable on the line was filled from user input in the lines above. For rules that name a common function. |
| `code_only` | Require the API pattern outside quoted text and comments; suitable for call/settings rules that do not need string-literal contents. |
| `secret_group` | The regex capture group containing the complete credential value; used by `kind: secret` rules. |
| `message`, `fix` | Optional explanation and advice shown with the finding. |
| `examples_vulnerable` | Lines the rule must match. Checked every time the rule is saved. |
| `examples_safe` | Lines the rule must not match. |

#### Writing a good rule

1. Start from a real vulnerable line and a safe version of the same line.
2. Anchor the expression on a literal name (a function or API), then describe what makes
   the call dangerous: `db\\.query\\(\\s*"[^"]*"\\s*\\+` means "db.query( followed by a string
   and a +", which is string concatenation into SQL.
3. Put the safe variant in `exclude` instead of making `pattern` complicated.
4. Avoid `.*` at both ends and nested repetition such as `(a+)+`: they make a rule slow and
   broad. The tool refuses an expression that does not finish on its stress lines.
5. Add both kinds of examples. They are your regression test.
6. Use **Run it on the open scan** (or **Try it on any code**) in the rule editor to see
   what the rule marks in real code before saving.

#### What happens when you save

The tool checks the rule first. **Errors** block saving: a missing field, an expression
that does not compile or is too slow, an example of its own that the rule fails.
**Warnings** inform you but do not block: the rule matches everyday code or known-safe
code, or repeats another rule.

#### Editing rules that ship with the tool

Built-in and imported rules are never rewritten. Your change (a new severity, a stricter
pattern, or simply switching the rule off) is stored in `learned/edits.yaml`. It survives
an update of the tool, and **Undo my changes** removes it.

#### Where the rules are stored

| Origin | File | Changed by |
|---|---|---|
| built-in | `sca/rules/*.yaml` | the project (edit through the Rules page) |
| imported | `sca/rules/imported/*.yaml` | `tools/import_rules.py` |
| learned | `learned/rules.yaml` | AI Lab → Learning, after your approval |
| your own | `learned/custom.yaml` | the Rules page, `python -m sca rules new` |
| your edits | `learned/edits.yaml` | the Rules page, `python -m sca rules edit` |
| exclusions | `learned/overrides.yaml` | approved exclusions from AI Lab → Learning |
"""

RULE_GUIDE_AR = """
#### ما هي القاعدة؟

القاعدة تعبير نمطي واحد يعلّم السطر الخطر، مع المعلومات التي تظهر مع النتيجة. يقرأ المحرك
كل سطر كود (تُتجاوز التعليقات والأسطر الطويلة جداً المولَّدة آلياً) ويبلّغ عن السطر إذا
طابقه `pattern` ولم يطابقه `exclude`.

هذا وصف لقواعد YAML وليس لجميع محركات التحليل. رصد إعداد أو صيغة مفتاح دليل للمراجعة
ولا يثبت قابلية الاستغلال؛ اقرأ نطاق القاعدة وحدودها. يحتفظ جرد API ومعاينة الملفات
محلياً بالقيم الكاملة ومواضعها. القيمة المرصودة أثناء التشغيل فقط ترتبط بحدث الرصد،
إلا إذا تم التحقق من تطابق حرفي لها في ملفات المصدر.

| الحقل | المعنى |
|---|---|
| `id` | اسم فريد، مثل `MY-SQLI-001`. |
| `title` | وصف قصير يظهر في قائمة النتائج. |
| `languages` | اللغات التي تنطبق عليها القاعدة، أو `any` للجميع. TypeScript تستخدم أيضاً قواعد JavaScript، و Kotlin قواعد Java. |
| `files` | أنماط اختيارية لأسماء الملفات (`*.gradle` و `**/web/index.html`): عندها لا تقرأ القاعدة من ملفات لغاتها إلا ما يطابق مساره أو اسمه أحد هذه الأنماط. لا فرق بين الأحرف الكبيرة والصغيرة، و `**/` في البداية يطابق المجلد الأعلى أيضاً. |
| `cwe` | نوع الثغرة برقم CWE (مثل `CWE-89` لحقن SQL). منه يؤخذ الشرح ونص الإصلاح وفئة OWASP. |
| `severity` | الخطورة: `critical` أو `high` أو `medium` أو `low` أو `info`. |
| `confidence` | من 0 إلى 1: مدى ثقة القاعدة بنفسها. ابدأ القاعدة الجديدة بين 0.5 و 0.6، ومراجعاتك تحرّكها. |
| `pattern` | تعبير نمطي (بصيغة مكتبة `re` في بايثون) يعلّم السطر المصاب. |
| `exclude` | تعبير اختياري، إن طابق السطر أيضاً فيُتجاهل. بهذا تتعلّم القاعدة الصيغة الآمنة. |
| `ignore_case` | عدم التفريق بين الأحرف الكبيرة والصغيرة. |
| `near` و `within` | سياق اختياري: لا تعمل القاعدة إلا إذا طابق `near` سطراً يبعد `within` أسطر على الأكثر فوق السطر أو تحته. للأنماط التي هي كود عادي بمفردها. |
| `requires_taint` | القيمة `true` تعني: بلّغ فقط إذا كان متغيّر في السطر قد أُخذ من مدخلات المستخدم في الأسطر السابقة. للقواعد التي تذكر دالة شائعة. |
| `message` و `fix` | شرح ونصيحة اختياريان يظهران مع النتيجة. |
| `examples_vulnerable` | أسطر يجب أن تطابقها القاعدة. تُفحص عند كل حفظ. |
| `examples_safe` | أسطر يجب ألّا تطابقها القاعدة. |

#### كتابة قاعدة جيدة

1. ابدأ من سطر مصاب حقيقي ومن نسخة آمنة للسطر نفسه.
2. ثبّت التعبير على اسم حرفي (دالة أو واجهة)، ثم صِف ما يجعل الاستدعاء خطراً. مثلاً
   `db\\.query\\(\\s*"[^"]*"\\s*\\+` تعني: db.query( يتبعها نص ثم علامة +، أي دمج نص داخل SQL.
3. ضع الصيغة الآمنة في `exclude` بدلاً من تعقيد `pattern`.
4. تجنّب `.*` في الطرفين والتكرار المتداخل مثل `(a+)+` لأنهما يجعلان القاعدة بطيئة
   وواسعة. الأداة ترفض التعبير الذي لا ينتهي على أسطر الإجهاد.
5. أضف النوعين من الأمثلة، فهي اختبارك عند أي تعديل لاحق.
6. استخدم **شغّلها على الفحص المفتوح** (أو **جرّبها على أي كود**) في محرّر القواعد لترى ما
   تعلّمه القاعدة في كود حقيقي قبل الحفظ.

#### ماذا يحدث عند الحفظ؟

تفحص الأداة القاعدة أولاً. **الأخطاء** تمنع الحفظ: حقل ناقص، أو تعبير لا يُترجَم أو بطيء
جداً، أو مثال من أمثلة القاعدة تفشل فيه. **التحذيرات** تُعلمك ولا تمنع: القاعدة تطابق
كوداً عادياً أو كوداً معروفاً أنه آمن، أو تكرّر قاعدة أخرى.

#### تعديل القواعد المرفقة مع الأداة

القواعد المدمجة والمستوردة لا يُعاد كتابة ملفاتها. تعديلك (خطورة جديدة، أو نمط أدق، أو
مجرد تعطيل القاعدة) يُحفظ في `learned/edits.yaml`، فيبقى بعد تحديث الأداة، وزر
**ألغِ تعديلاتي** يزيله.

#### أين تُحفظ القواعد؟

| المصدر | الملف | من يغيّره |
|---|---|---|
| مدمجة | `sca/rules/*.yaml` | المشروع (عدّلها من صفحة القواعد) |
| مستوردة | `sca/rules/imported/*.yaml` | السكربت `tools/import_rules.py` |
| متعلَّمة | `learned/rules.yaml` | مختبر الذكاء الاصطناعي ← التعلّم بعد مصادقتك |
| قواعدك | `learned/custom.yaml` | صفحة القواعد أو `python -m sca rules new` |
| تعديلاتك | `learned/edits.yaml` | صفحة القواعد أو `python -m sca rules edit` |
| الاستثناءات | `learned/overrides.yaml` | الاستثناءات المصادَق عليها في مختبر الذكاء الاصطناعي ← التعلّم |
"""

FLUTTER_GUIDE_EN = """
#### What is analysed

**Flutter and Android projects** are scanned like any folder, with more checks: the Dart
code (pattern rules and input tracing), `AndroidManifest.xml`, the network security config
and FileProvider paths under `res/xml`, the Gradle build files, `key.properties` and
keystore files, the iOS `Info.plist`, and `pubspec.yaml` with `pubspec.lock`.

**App files** (`.apk`, `.aab`, `.apks`, `.xapk`, `.apkm`) are decoded in Python and never
installed or run. The tool reads the binary manifest and resources, the strings of the DEX
files, the signature and its certificate, the bundled assets, and the Flutter build:

| Build | What it holds | What the tool gets from it |
|---|---|---|
| debug | `kernel_blob.bin`: the Dart program with its source | the Dart source files of the app, checked by the Dart rules |
| profile, release | `libapp.so`: the Dart program as machine code | its strings (URLs, SQL, keys), the build mode, obfuscation, package names |

Each decoded part becomes a file of the scan (`AndroidManifest.xml`, `res/xml/...`,
`dart/lib/...`, `lib/arm64-v8a/libapp.so` as a list of strings, `_sca/build.txt`,
`_sca/signing.txt`, `_sca/packages.txt`), so every finding points to a file and a line.

#### How to scan an app

1. On **New scan**, type the path of a local file or folder, choose an **App file…**,
   press **Upload**, or drop the file on the page. For a split Android app, select its
   folder or upload (or drop) the base and its parts together. The recognised stack
   (Android, Kotlin, Flutter, an app package) is shown before the scan.
2. In **Scan settings**, keep **Flutter / Android checks** on. **Decompile and verify app
   files** also runs jadx and apksigner when they are installed.
3. The **App** tab of the result shows the app facts: package, version, build mode, SDK
   levels, permissions, components, deep links, packages and the signing certificate.
   The findings of a mobile app carry an OWASP Mobile Top 10 (2024) risk and a MASVS group.
4. The **APIs & keys** tab lists every server address, API call, API path, key and service
   identifier, each with the file and line of every place it occurs. Each key also shows
   the rules that detected it, its danger (0-10) and its live test.

In the classic dashboard the same steps start in **Scan input**; the app panel and the
**APIs and keys** panel are on its Dashboard tab.

#### APIs and keys

The tab (the panel in the classic dashboard) starts with the **alerts**, the most serious first: keys and tokens inside the
app, unencrypted `http://` addresses, test servers and tunnels (staging, ngrok), private
IP addresses, keys in the query of an address, webhook addresses and bot tokens, a bundled
`.env` file, and reminders to check the access rules of Firebase, Supabase or S3. Its tabs:

| Tab | What it lists |
|---|---|
| Keys | key (masked), service and its category, the rules that detected it, where it is, danger (score out of 10, level, damage) and live test; a row opens to show what an attacker can do, every kind of damage, why this danger, what to do and the result of the test |
| Server addresses, Hosts | every URL and server, its service (Firebase, Supabase, AWS, Stripe ... or the app's own) and alerts |
| API calls | HTTP, WebSocket and GraphQL calls with method and target (source code and debug builds) |
| API paths | paths such as `/api/v1/login` that compiled code keeps as texts |
| Service IDs | Firebase project, app ID, OAuth client ID, AdMob, Sentry ... |
| .env entries | the observed values of bundled `.env` files and their source locations |

A release build keeps no code text, but it keeps every text of the code in `libapp.so`:
addresses and keys stay readable even with `--obfuscate`. Nothing is contacted: the
addresses are only read. Only the opt-in **Test all keys** button of the web interface
sends the keys of a scan to their services, after a consent dialog; it is off in hosted
mode. A key of a known provider (OpenAI, Anthropic, Groq, OpenRouter, Gemini and other AI
providers, Google, GitHub, GitLab, Slack, Stripe, SendGrid, Telegram, AWS ...) gets one
read-only request to the provider's own address; a key no request can test (a password,
a private key, a webhook) is assessed from what and where it is. Every key gets a danger
from 0 to 10 and its kinds of damage. The same button checks every Firebase resource found
(Realtime Database, Storage, Firestore) with an anonymous read-only request: the table
**Backend access without signing in (Firebase)** shows *None (open)* and a critical danger
when it answers without authentication, *Required* (protected) when it refuses. Every check
only reads; nothing is changed or deleted. The results are kept with the scan and in the
reports. The same list is in the reports and in `python -m sca flutter apis <app or
folder>`.
"""

FLUTTER_GUIDE_AR = """
#### ما الذي يُحلَّل؟

**مشاريع Flutter و Android** تُفحص كأي مجلد، مع فحوص إضافية: كود Dart (قواعد الأنماط
وتتبّع المدخلات)، وملف `AndroidManifest.xml`، وإعدادات أمان الشبكة ومسارات FileProvider
في `res/xml`، وملفات بناء Gradle، وملف `key.properties` وملفات مخازن المفاتيح، وملف
`Info.plist` في iOS، والملفان `pubspec.yaml` و `pubspec.lock`.

**ملفات التطبيقات** (`.apk` و `.aab` و `.apks` و `.xapk` و `.apkm`) تُفكّ ببايثون ولا
تُثبَّت ولا تُشغَّل أبداً. تقرأ الأداة ملف manifest الثنائي والموارد، ونصوص ملفات DEX،
والتوقيع وشهادته، والملفات المضمَّنة (assets)، وبناء Flutter:

| نوع البناء | ماذا يحتوي | ماذا تستخرج منه الأداة |
|---|---|---|
| debug (تصحيح) | `kernel_blob.bin`: برنامج Dart مع كوده المصدري | ملفات Dart المصدرية للتطبيق، وتفحصها قواعد Dart |
| profile و release | `libapp.so`: برنامج Dart بلغة الآلة | نصوصه (العناوين واستعلامات SQL والمفاتيح) ونوع البناء والتمويه وأسماء الحزم |

كل جزء مفكوك يصبح ملفاً في الفحص (`AndroidManifest.xml` و `res/xml/...` و `dart/lib/...`
و `lib/arm64-v8a/libapp.so` كقائمة نصوص و `_sca/build.txt` و `_sca/signing.txt` و
`_sca/packages.txt`)، فتشير كل نتيجة إلى ملف وسطر.

#### كيف تفحص تطبيقاً؟

1. في صفحة **فحص جديد** اكتب مسار ملف أو مجلد، أو اختر **ملف تطبيق…**، أو اضغط **رفع**،
   أو اسحب الملف وأفلته على الصفحة. للتطبيق المجزّأ، اختر المجلد الذي يجمعه أو ارفع (أو اسحب)
   الملف الأساسي وأجزاءه معاً. ويظهر نوع المشروع (Android أو Kotlin أو Flutter أو حزمة تطبيق)
   قبل الفحص.
2. في **إعدادات الفحص** أبقِ **فحوص Flutter و Android** مفعّلة. والخيار **فك ترجمة ملفات
   التطبيق والتحقق منها** يشغّل أيضاً jadx و apksigner إن كانا منصَّبين.
3. يعرض تبويب **التطبيق** في النتيجة حقائق التطبيق: الحزمة والإصدار ونوع البناء ومستويات SDK
   والصلاحيات والمكوّنات والروابط العميقة والحزم وشهادة التوقيع. وتحمل نتائج تطبيق الجوال
   فئة من OWASP Mobile Top 10 (2024) ومجموعة من MASVS.
4. وتبويب **الواجهات والمفاتيح** يعرض كل عنوان خادم واستدعاء API ومسار API ومفتاح ومعرّف
   خدمة، مع الملف والسطر لكل موضع يظهر فيه. ولكل مفتاح أيضاً القواعد التي اكتشفته وخطورته
   (من 0 إلى 10) واختباره الحي.

وفي الواجهة الكلاسيكية تبدأ الخطوات نفسها من **مصدر الفحص**، وقسم التطبيق وقسم **واجهات API
والمفاتيح** في تبويب اللوحة.

#### واجهات API والمفاتيح

يبدأ التبويب (القسم في الواجهة الكلاسيكية) **بالتنبيهات** من الأخطر: المفاتيح والرموز داخل التطبيق، والعناوين غير المشفّرة
`http://`، وخوادم الاختبار والأنفاق (staging و ngrok)، وعناوين IP الخاصة، والمفاتيح داخل
عنوان الطلب، وعناوين Webhook ورموز البوتات، وملف `.env` المضمَّن، وتذكيرات بفحص قواعد الوصول
في Firebase و Supabase و S3. وفيه التبويبات:

| التبويب | ماذا يعرض |
|---|---|
| المفاتيح | المفتاح (مخفيّاً جزئياً)، والخدمة وفئتها، والقواعد التي اكتشفته، وموضعه، والخطورة (الدرجة من 10 والمستوى والضرر)، والاختبار الحي؛ والصف يُفتح ليعرض ما يستطيع المهاجم فعله وكل أنواع الضرر وسبب هذه الخطورة وما العمل ونتيجة الاختبار |
| عناوين الخوادم والخوادم | كل عنوان وخادم، وخدمته (Firebase و Supabase و AWS و Stripe ... أو خادم التطبيق نفسه) وتنبيهاته |
| استدعاءات API | استدعاءات HTTP و WebSocket و GraphQL مع الطريقة والهدف (الكود المصدري ونسخ debug) |
| مسارات API | مسارات مثل `/api/v1/login` يحتفظ بها الكود المترجم كنصوص |
| معرّفات الخدمات | مشروع Firebase ومعرّف التطبيق ومعرّف عميل OAuth و AdMob و Sentry ... |
| قيم ملفات env. | القيم المكتشفة في ملفات `.env` المضمَّنة ومواضعها في الملفات |

نسخة release لا تحتفظ بنص الكود، لكنها تحتفظ بكل نصوصه في `libapp.so`: فالعناوين والمفاتيح
تبقى مقروءة حتى مع `--obfuscate`. ولا يُتصل بأي عنوان: العناوين تُقرأ فقط. والزر الاختياري
**اختبر كل المفاتيح** في واجهة الويب وحده يرسل مفاتيح الفحص إلى خدماتها بعد نافذة موافقة، وهو
معطَّل في وضع الاستضافة. مفتاح المزوّد المعروف (OpenAI و Anthropic و Groq و OpenRouter و Gemini
وغيرها من مزوّدي الذكاء الاصطناعي، و Google و GitHub و GitLab و Slack و Stripe و SendGrid و
Telegram و AWS ...) يُرسل في طلب قراءة واحد إلى عنوان المزوّد الرسمي، والمفتاح الذي لا يمكن
اختباره بطلب (كلمة مرور أو مفتاح خاص أو webhook) يُقيَّم بحسب نوعه ومكانه. ويأخذ كل مفتاح خطورة
من 0 إلى 10 وأنواع الضرر. والزر نفسه يفحص كل مورد Firebase اكتُشف (Realtime Database و Storage
و Firestore) بطلب قراءة مجهول: يعرض جدول **الوصول إلى الخلفية دون تسجيل دخول (Firebase)** في
عمود المصادقة «لا شيء (مفتوح)» وخطورة حرجة إذا أجاب دون مصادقة (مكشوف)، و«مطلوبة» إذا رفض
(محمي). كل الفحوص للقراءة فقط، دون أي تعديل أو حذف. وتُحفظ النتائج مع الفحص وفي التقارير. والقائمة نفسها في التقارير وفي
الأمر `python -m sca flutter apis <تطبيق أو مجلد>`.
"""


def setting(key: str, lang: str) -> Tuple[str, str]:
    """(label, help) of a setting in the given language ("en" or "ar")."""
    item = SETTINGS[key]
    index = 1 if lang == "ar" else 0
    return item["label"][index], item["help"][index]
