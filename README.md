# Secure Code Analyzer

**Intelligent Source Code Vulnerability Detection and Security Assessment Platform**

Choose a project path, upload a source ZIP, or select a built Android package. The tool
covers **Android in every form** (APK, AAB and split APK sets, Java, Kotlin, Flutter/Dart
sources) and the **popular web stacks**: Node.js, JavaScript and TypeScript (Express,
Next.js, React), Python (Django, Flask, FastAPI) and PHP (Laravel). It recognises the stack
of a project before the scan, scans the code with several
static analysis engines, reviews the results with AI (a cloud API or a local model),
separates confirmed findings from probable ones, scores the project, and **learns**: what
the AI discovers becomes a proposed rule that is validated automatically and activated only
after you approve it. Flutter and Android apps are analysed both as source projects and as
built packages (APK, AAB and split APK sets). Static scans decode and read packages;
the separate **Runtime** tab records a real process on a configured Android lab.

Fresh scans in the web interface show original credential values and API addresses, with
clickable file/line previews. Report downloads from the interface include the original evidence available
in that scan. Local history stores the original evidence separately and restores it when
reopening a scan. Legacy archives without evidence need one rescan to recover values.
CLI output retains its existing masked representation.

> وثيقة المشرف: **[docs/SUPERVISOR_AR.md](docs/SUPERVISOR_AR.md)** ([PDF](docs/SUPERVISOR_AR.pdf)، يُولَّد من ملف md، وعند الاختلاف فملف md هو المعتمد) ·
> الدليل الكامل بالعربية: **[docs/GUIDE_AR.md](docs/GUIDE_AR.md)** ·
> تشغيل المنصة على خادم: **[docs/DEPLOY_AR.md](docs/DEPLOY_AR.md)** ·
> الشرح المصوَّر بكل المخططات: **[docs/DIAGRAMS_AR.md](docs/DIAGRAMS_AR.md)** ·
> هيكل بحث التخرج: **[docs/THESIS_OUTLINE_AR.md](docs/THESIS_OUTLINE_AR.md)**
>
> Rules guide (EN + AR): [docs/RULES.md](docs/RULES.md) ·
> Flutter and Android apps: [docs/FLUTTER.md](docs/FLUTTER.md) ([العربية](docs/FLUTTER_AR.md)) ·
> Diagrams explained: [docs/DIAGRAMS.md](docs/DIAGRAMS.md) ·
> Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
> Web interface API: [docs/WEB_API.md](docs/WEB_API.md) ([front-end](web/README.md))

![Results overview](docs/images/dashboard.png)

*The results overview of the web interface (`python -m sca ui`) after a scan of the
deliberately vulnerable sample `samples/vulnerable_app`. More screenshots are in
[The web interface](#the-web-interface).*

## Quick start

Requirement: **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/); on
Windows tick *Add python.exe to PATH* during installation).

**Windows:** download the repository (Code → Download ZIP), unzip it, double-click `run.bat`.

**Linux / macOS:**

```bash
git clone https://github.com/blackangiliq/graduate_project.git
cd graduate_project
./run.sh
```

The first run creates a virtual environment and installs the requirements (a few minutes).
The launchers then run `python -m sca ui`, and the web interface opens at
<http://127.0.0.1:8765>. On **New scan**, pick the vulnerable sample under **Try it on a
sample**, then press **Analyze** to see a full example on the deliberately vulnerable app in
`samples/vulnerable_app`. The built front-end is part of the repository, so running the
analyzer needs Python only; Node.js is needed only to change the interface
([web/README.md](web/README.md)). The previous Streamlit dashboard is still available with
`python -m sca ui --classic` (<http://localhost:8501>).

While a scan runs, the interface shows what it is doing as it does it: each step as it
starts (collecting files, the recognised stack, each engine, input tracing, merging, ML,
AI, scoring), what the step found and how long it took. The same steps stay on the
**Overview** tab of the result (*Show the scan log*), are printed by the command line, and
are saved in the JSON report (`steps`).

### Run on a server

Run `docker compose up -d --build --wait` from the project directory on a Linux host.
The container runs the web interface in hosted mode (`SCA_HOSTED=1`,
`python -m sca ui --host 0.0.0.0 --port 8501 --no-browser`). It accepts browser uploads up
to 50 MiB for one file (128 MiB for a split APK set). Configure a read-only project
directory to enable server paths alongside uploads. Hosted scans are not saved; reports
are downloadable while the result is open. The container includes JADX for Android
bytecode analysis. Follow the [Arabic deployment guide](docs/DEPLOY_AR.md) for access from
another device, the allowed host names (`SCA_PUBLIC_HOST`) and the optional mount.

## The web interface

`python -m sca ui` (also started by `run.bat` and `run.sh`) runs a small server written
with the Python standard library (`sca/web/`) on <http://127.0.0.1:8765> and opens the
browser. The server serves a React + TypeScript front-end (`web/`, built into
`sca/web/static/`, see [web/README.md](web/README.md)) and the JSON API described in
[docs/WEB_API.md](docs/WEB_API.md). The interface is in English and Arabic (with a
right-to-left layout in Arabic) and has a light and a dark theme; both switches are at the
bottom of the side navigation. Its pages:

| Page | What it is for |
|---|---|
| **New scan** | Type a path, choose a **Folder…** or an **App file…**, press **Upload**, or drop an APK, AAB or project ZIP on the page (several APKs dropped together are read as one split app). While you choose, the stack is recognised from the manifests and file names and shown as chips (Laravel, Next.js, Android ...) with the files that show it. All settings are in one collapsible **Scan settings** panel, each with its help text. **Analyze** shows the progress with the step log; the samples and the downloaded training labs are under **Try it on a sample**. |
| **Results** | One scan in tabs: **Overview** (score, grade, severities, OWASP categories, files, **Rules that found something** (every rule that fired, with its count, a link to the rule and to its findings), languages, engines and the scan log), **Findings** (list and detail side by side: code, evidence, explanation, fix, AI review, the rule ids as links to the rules, and the review buttons **Real weakness** / **False alarm**), **APIs & keys** (every address, server, network call, configuration value and key with its places and warnings; see [Keys: danger, damage and live test](#keys-danger-damage-and-live-test)), **App** (app facts), **Files** (or **Decoded files** for an app package), **Runtime** (Android lab captures) and **Reports** (HTML, PDF, JSON, SARIF). |
| **Rules** | The rule library (search, filters by language, origin and state, switch on or off, import and export) and a guided rule editor in five steps: what the rule finds; the pattern, in a coloured field that explains each part, with snippet buttons, **From an example…** (build a pattern from an example line) and **Ready patterns** (ready-made security patterns); vulnerable and safe example lines tested as you type, and **Run it on the open scan**; the texts the user reads; **Check the rule** (the full check) before saving. **Regex help** opens a window with the whole regular-expression syntax, recipes and good practice. |
| **AI Lab** | **Auditor**: the AI gets the scan report and the analyzer's tools (overview, list and get findings, list and read files, search code, the API inventory, app facts, test a regex, check and propose rules, set verdicts, add findings). Changing verdicts, adding findings and turning on rules that pass every check each need your permission. **Learning**: the queue of proposed rules with approve and reject, learning from the open scan, from your reviews or for coverage gaps, and a coverage heat map (rules per language and weakness). **AI provider**: the provider settings, saved and tested. |
| **History** | Saved scans with search, the score trend of each project, and delete. |
| **Guide** | Quick start, every setting, writing rules, Flutter and APK, the diagrams, the command line, references and limits, and the documents of the repository. |

**Address options.** `?lang=ar` (or `en`), `?theme=light` (or `dark`, `system`) and
`?target=<path>` in the address choose the language, the theme and the path on **New scan**
for that visit, for example `http://127.0.0.1:8765/?lang=ar&theme=dark`. The page itself is
chosen after `#/`: `#/scan`, `#/results/<scan>/findings`, `#/rules/<rule id>`,
`#/ai/learning`, `#/history`, `#/guide/diagrams` ([web/README.md](web/README.md)).

**Security of the interface.** The server binds to `127.0.0.1` unless `--host` says
otherwise. Every API call must carry a token that is created at each start and written into
`index.html`; the `Host` and `Origin` headers must name the server (this stops DNS
rebinding); every response has a strict Content-Security-Policy. Details:
[docs/WEB_API.md](docs/WEB_API.md#security).

**Apps.** On **New scan**, select a file or directory, paste its path, or upload a
source ZIP or Android package (`.apk`, `.aab`, `.apks`, `.xapk`, `.apkm`). For a
split install, select the directory containing the exported APKs or upload the APKs
together. Selecting a local `base.apk` offers to include its adjacent parts. A source ZIP
can contain project files at the root or under a single wrapper directory. It is unpacked
temporarily. The **Flutter sample** selects the deliberately vulnerable Flutter app in
`samples/flutter_vulnerable_app`. For a Flutter or Android target the result adds the
**App** tab (package, versions, build mode, signing, permissions, components, deep links,
Dart packages), the **APIs & keys** tab (every server address, API call, API path and key,
with its places and alerts; full original values) and the OWASP Mobile Top 10 (2024)
categories on the **Overview**.

**The classic dashboard.** `python -m sca ui --classic` starts the previous Streamlit
dashboard (`app.py`) at <http://localhost:8501>, with its splash screen, introduction pages
(`SCA_SKIP_INTRO=1` turns them off), scan workspace and tabs. It has no key danger
assessment, no AI auditor and no address options; the screenshots below show the web
interface.

**Training labs.** `infected_project/labs.json` lists 15 deliberately vulnerable
open-source applications from different sources (OWASP, security companies, independent
authors), three of them Flutter apps, with their links and licences
([infected_project](infected_project/README.md)). Four earlier labs (govwa, railsgoat,
WebGoat.NET, Damn Vulnerable C Program) were removed from `labs.json`, because the platform
no longer targets Go, Ruby, C# and C. `python infected_project/fetch_labs.py` downloads them
at pinned commits; the downloaded labs appear under **Try it on a sample** (the first 16
samples and labs; any lab can also be scanned by its path, or with the classic dashboard's
**Training lab** selector), and `python infected_project/scan_labs.py` scans all of them
([RESULTS.md](infected_project/RESULTS.md), [REVIEW.md](infected_project/REVIEW.md)).

Screenshots of the web interface (light theme, 1440×900; every page also exists in Arabic
as `docs/images/<name>.ar.png`; `python tools/ui_screenshots.py` takes them again from a
running server):

| | |
|---|---|
| **New scan** - path, folder, app file or upload, recognised stack, settings | **Results → Overview** - score, severities, OWASP categories, files, rules that found something |
| ![New scan](docs/images/ui-scan.png) | ![Results overview](docs/images/dashboard.png) |
| **Results → Findings** - list and detail, code, evidence, fix, review buttons | **Results → APIs & keys** - keys with the rules that found them, danger, live test |
| ![Findings](docs/images/findings.png) | ![APIs and keys](docs/images/ui-keys.png) |
| **Results → App** - the facts of an Android or Flutter app | **Rules** - the library and the guided editor |
| ![App facts](docs/images/ui-app.png) | ![Rules](docs/images/ui-rules.png) |
| **Rules → New rule** - written in five steps, checked before saving | **Rules** - a rule with its examples tested as you type (tall page) |
| ![New rule](docs/images/ui-rule-new.png) | ![Rule editor with live tests](docs/images/ui-rule-try.png) |
| **AI Lab → Auditor** - the AI checks a scan with the analyzer's tools | **AI Lab → Learning** - proposals, learning, coverage map |
| ![AI auditor](docs/images/ui-auditor.png) | ![Learning](docs/images/learning.png) |
| **AI Lab → AI provider** - provider, address, model, key | **History** - saved scans and score trends |
| ![AI provider](docs/images/ui-settings.png) | ![History](docs/images/ui-history.png) |
| **Guide** - quick start | **Guide → Diagrams** - each diagram with its explanation |
| ![Guide](docs/images/ui-guide.png) | ![Diagrams](docs/images/ui-guide-diagrams.png) |
| **العربية** - النتائج | **العربية** - الواجهات والمفاتيح |
| ![Arabic findings](docs/images/findings.ar.png) | ![Arabic APIs and keys](docs/images/ui-keys.ar.png) |
| **العربية** - القواعد | **العربية** - المخططات مع شرحها |
| ![Arabic rules](docs/images/ui-rules.ar.png) | ![Arabic diagrams](docs/images/ui-guide-diagrams.ar.png) |

### Keys: danger, damage and live test

Every key, token and password the scan finds is listed on **Results → APIs & keys** with its
service and category (AI model, cloud, payment, messaging ...), **Detected by** (every rule
that reported it, as links to the rule), where it is, its **Danger** (a score out of 10, a
level and the kinds of damage) and its **Live test**. Summary cards above the table count
the keys, the dangerous keys (high or critical), accepted operations (or keys not
tested yet) and the addresses. A row opens to show the key's potential impact,
every kind of damage, why it got this danger, what to do, and the result of the live test
with the account facts the provider returned and the evidence.

**Test all N keys** (after a consent dialog; local mode only) gives every key that was not
dismissed a result (`sca/keyrisk.py`), and also checks every discovered Firebase resource.
Every check only reads: nothing is written, changed or deleted.

The local key table shows complete retained values, a copy button, the detection rules,
source locations and the latest danger assessment. Each key expands into individual
operations with their HTTP status, outcome and reason. Counters distinguish attempted,
successful, denied, invalid-credential, inconclusive and unattempted checks. They count
actual operations, not keys: one Google key can have several service checks. The totals
describe the latest saved results and survive reloading the page; exports include them.
A successful public Firebase configuration read does not establish private data access,
and a denied request does not prove a key is valid or universally safe.

Known public SDK initialization keys remain visible with exact-fingerprint provenance.
For example, the documented OneSignal Firebase initialization constant is not treated
as an application-owned server secret. Private OneSignal API keys are still detected.
Only an exact known fingerprint receives this classification; other Google keys keep
their own findings and service-check results.

- **Live test.** 34 of the 52 providers in the catalog (15 of them AI providers) have a
  configured, bounded read-only operation at the provider's own HTTPS address, including
  the conditional AWS key-pair check: a model list (OpenAI, Anthropic, Groq, Mistral, Cohere, Fireworks,
  Together AI), key or account information (OpenRouter, xAI, Hugging Face, Replicate,
  ElevenLabs), a balance (DeepSeek, Stripe), LangSmith sessions, Pinecone indexes, the
  Google services check (`google_key_check`, Gemini keys included), the GitHub, GitLab and
  Slack token check (`token_check`), npm, DigitalOcean, Cloudflare, Postman, Notion,
  Airtable, Heroku, Square, Telegram, Discord, SendGrid, Mailgun and Mapbox. An AWS access
  key is checked with a signed STS `GetCallerIdentity` request when its secret key is found
  next to it. Requests never follow a redirect, time out after 15 s, and the key is removed
  from every retained network-evidence field. The result is *operation accepted*,
  *request denied*, *credential rejected*, *public metadata only* or *inconclusive*.
  A successful model catalog request does not establish generation, billing or private-data
  access. Google checks cover seven operations: Geocoding, Time Zone, Elevation, YouTube
  categories, Gemini models, Firebase public configuration and Translation languages.
- **Assessment.** A key without a configured verification (a password, a private key, a webhook (a request
  would post a message), a Twilio or PayPal key without its pair, a Supabase `service_role`
  token, an FCM legacy server key, a provider without a bounded credential-specific read-only check) is assessed
  from what it is and where it is.
- **Danger.** `assess()` combines the severity, what a working key of that provider allows,
  where the key is (inside an app package anyone can extract it; only in test code; public
  by design; a known public test key; an expired JWT; a `service_role` token) and the live
  operation evidence into a score from 0 to 10 and
  a level: critical from 9, high from 7, medium from 4.5, low from 2, else info. The kinds
  of damage are costs, data, changes, account, messages, money, code (supply chain),
  infrastructure, identity, privacy and quota, in English and Arabic.
  Google assessments name only the operations actually accepted: externally accepted
  Maps operations are high (7/10), public Firebase configuration alone is low (2.5/10),
  and known SDK fixtures are informational (1/10). Possible billing/quota impact is not
  a claim that charges occurred, private data was read, or all Google APIs are usable.
  These are triage estimates, not computed CVSS scores.
- **Backend access without signing in (Firebase).** Every Firebase resource the scan found
  (the Realtime Database, a Storage bucket or object, a Firestore document or collection)
  gets bounded anonymous, read-only checks (`sca/firebase_check.py`) and a danger
  (`keyrisk.assess_resource`). New evidence distinguishes empty responses (1/10), names
  or metadata only (2/10), and bounded record content (5/10, provisional). Older saved
  allowed read/list evidence without record counts retains its previous 6/10 estimate.
  A shallow database read or storage metadata listing does not demonstrate file-content
  or write access. An explicitly requested one-byte file-content read is high (8/10), with
  the sensitivity and intended audience still requiring review. A refused anonymous
  operation is *invalid*, low (3/10), without claiming every path is protected. Not found,
  unavailable, untested or unclear results leave authentication **unknown** (`null`).
  By default, one listing page is checked and file content is not downloaded.
  The table **Backend access without signing in (Firebase)** shows the resource, its address, the observed authentication outcome, the
  Danger and the Live test, with the full evidence in each row; each resource also has its
  own **Check** button.

The results of keys and resources are saved with the scan (`ScanResult.key_checks`) and written back to the
history, so they are shown again after a reload, and they go into the reports: the HTML and
PDF reports get the columns Danger, Damage and Live test, and the JSON report has
`key_checks`. The keys of AI providers are found by built-in rules
(`sca/rules/ai_keys.yaml`: Groq, xAI, OpenRouter, Replicate, Fireworks, ElevenLabs,
LangSmith, Pinecone and Together AI by their prefixes; DeepSeek, Mistral, Azure OpenAI,
OpenAI-style `sk-` keys, Deepgram/AssemblyAI and 64-hex Together keys by the name next to
them), by the imported Gitleaks rules (OpenAI, Anthropic, Cohere, Hugging Face, Perplexity)
and by the secrets engine (Google keys, Gemini included). Tests:
`tests/test_key_risk.py` and `tests/test_mobile_keys.py` (an APK with keys hidden in compiled
Dart strings, DEX strings, string resources, assets and a bundled `.env`: each found once,
named and assessed, with original values retained for the local interface and reports).
The danger is this tool's estimate, not a measured loss, and a
rejected request does not prove that a key is safe.

Six contextual rules in `sca/rules/maps_service_keys.yaml` add SambaNova and the mapping
services MapTiler, Geoapify, HERE, TomTom and LocationIQ. They require provider context
for ambiguous formats. Existing imported rules identify Cerebras and OneSignal server
tokens. The catalogue explains which providers have a configured live operation and
which receive only a static assessment; recognition alone does not mean a key was tested.

The **API checks** pane also runs anonymous GET requests sequentially against discovered
API addresses and resolvable base/path pairs. The History page can check the newest saved
scan of every app in one job, including its keys. Each endpoint keeps its actual HTTP
result, returned record count, risk estimate, discovery source and bounded response text.
The counters distinguish endpoint attempts from HTTP request attempts, including soft-404 control
requests, and cancellation preserves completed results.

Optional Firebase discovery tests a small, visible dictionary of configuration/public
paths on observed RTDB databases and explicit Firestore project IDs. Guesses remain
marked as guesses. Content reads default to 10 immediate records and 32 KiB; child names,
Storage metadata, empty responses and truncated bodies are shown separately. Public data
is not automatically classified as a private-data breach. Generic API reads use the byte
limit, since a server need not honor pagination. Excluded SDK URLs, unresolved paths and
budget omissions stay visible. Saved responses are retained in `endpoint_checks` and
included as escaped evidence in HTML and structured evidence in JSON exports.

Command line:

```bash
python -m sca ui                                     # the web interface, http://127.0.0.1:8765
python -m sca ui --classic                           # the classic Streamlit dashboard, port 8501
python -m sca scan path/to/project --format html,json,sarif,pdf
python -m sca scan android-source.zip --lang ar
python -m sca scan path/to/project --llm --deep --strict --lang ar
python -m sca scan app-release.apk                   # an Android app package (APK, AAB, APK set)
python -m sca flutter info app-release.apk           # package, build mode, signing, components
python -m sca flutter apis app-release.apk           # server addresses, API calls and keys, with their places
python -m sca doctor       # which engines, AI parts and optional app tools are available
```

## Connecting an AI provider

The static scan and the ML classifier work with no setup. For AI review, deep scan, the AI
auditor and rule learning, choose a provider on **AI Lab → AI provider** (in the classic
dashboard: **Scan settings**) or on the command line:

```bash
python -m sca config --provider openai --model <model-name>     # asks for the API key
python -m sca config --provider anthropic --model <model-name>
python -m sca config --provider gemini --model <model-name>
python -m sca config --provider ollama --model qwen2.5-coder:7b # local, no key
```

| Provider | Kind | Notes |
|---|---|---|
| `openai`, `gemini`, `openrouter`, `groq`, `deepseek`, `mistral` | cloud API | OpenAI chat-completions format |
| `anthropic` | cloud API | Claude Messages API |
| `custom` | any OpenAI-compatible server | LM Studio, vLLM, a company gateway |
| `ollama` | local model | nothing leaves the computer |

The key is stored in `.env` in the project folder (git-ignored, never written to reports or
the database). **Privacy:** with a cloud provider, the code under review is sent to that
provider. Secrets the tool detects are masked first; secrets it does not detect are not.
Use Ollama when the code must stay on the machine. Cloud APIs are billed by their provider:
one request per reviewed finding, one per file in a deep scan, up to two per proposed rule,
and one per step of the AI auditor (two when a reply has to be corrected).

## How it works

![Full pipeline](docs/images/pipeline.png)

Click the image to enlarge it. Arabic version: [docs/images/pipeline.ar.png](docs/images/pipeline.ar.png). The eight diagrams (overview, usage steps, pipeline, taint analysis, finding status, learning loop, rules, keys) are drawn as plain SVG, in English and Arabic, by `tools/build_diagrams.py` (`--png` renders the PNG files with a local Chrome or Edge; see [docs/diagrams/README.md](docs/diagrams/README.md)); the counts they quote are read from the code when they are drawn. They are explained in [docs/DIAGRAMS.md](docs/DIAGRAMS.md) and, with a worked example, in [docs/DIAGRAMS_AR.md](docs/DIAGRAMS_AR.md).

![Keys: from a string in the app to a kept danger score](docs/images/keys.png)

| Stage | Code | Tools and techniques |
|---|---|---|
| 0. Input | `sca/web/`, `web/`, `app.py`, `sca/__main__.py` | Web interface: a standard-library HTTP server (`http.server`) with a JSON API and a React + TypeScript front-end; the classic Streamlit dashboard (`--classic`); argparse command line; tkinter folder dialog |
| 1. Collect | `sca/walker.py`, `sca/stack.py`, `sca/flutter/` | `os.walk`, extension-to-language map (43 extensions; 7 code languages: Python, JavaScript, TypeScript, PHP, Java, Kotlin, Dart, plus configuration, HTML pages and JSP and EJS templates; shell scripts and SQL dumps are read for secrets only; a backup copy such as `config.php.dist` is read as the original), binary/minified/size filters. Stack detection (`stack.detect`) from manifests and file names only: Next.js, Express, NestJS, Fastify, React, Vue, React Native, Node.js, Laravel, PHP, Django, Flask, FastAPI, Python, Spring, Java, Android, Kotlin, Flutter and app packages; shown before a scan and stored in `ScanResult.stack`. An app package is decoded instead (own readers for ZIP, binary and protobuf XML, `resources.arsc`, DEX, APK signatures, the Dart kernel and the AOT snapshot) into virtual files |
| 2. Detect | `sca/engines/`, `sca/rules/`, `sca/flutter/checks.py` | Secrets: regex key formats (12 in the engine, 28 built-in credential rules: the 15 AI-provider key formats of `ai_keys.yaml`, 6 contextual service-key rules in `maps_service_keys.yaml`, the 2 Dart formats in `dart.yaml` and 5 others; 309 imported from Gitleaks and Betterleaks) + Shannon entropy. Pattern rules: 239 built-in YAML pattern rules + 56 imported (DevSkim, CodeQL Android adaptations) + your own (PyYAML, Python `re`) + learned rules; pages and templates also get the JavaScript rules inside their `<script>` code, and build scripts (`*.sh`) get the Flutter build rules that name them. 64 of the 267 built-in rules were written for the focused stacks: 19 for Kotlin (Android and Ktor, `kotlin.yaml`), 18 for Laravel (`php.yaml`), 15 for Express and 12 for Next.js (`javascript.yaml`). Python: `ast` module, taint analysis with function summaries. Flutter/Android: 52 structural checks of the manifest, network security config, Gradle, signing, Info.plist, build mode and Dart dependencies. Optional: Bandit, Opengrep/Semgrep, Gitleaks through `subprocess` + JSON |
| 3. Refine | `sca/learn/feedback.py`, `sca/engines/taint_lite.py` | Beta-posterior rule confidence and quarantine from your reviews; heuristic input tracing for JavaScript/TypeScript (Express, Next.js), PHP (Laravel), Java and Kotlin (Android intents, Ktor `call.parameters`, Kotlin string templates) and Dart |
| 4. Merge | `sca/merge.py`, `sca/cwe.py` | Deduplication, noisy-OR confidence, CWE normalization, OWASP Top 10 (2021) mapping (plus OWASP Mobile Top 10 2024 and MASVS for apps), English/Arabic knowledge base, SHA-256 fingerprints |
| 5. ML | `sca/ai/classifier.py` | scikit-learn: code tokenizer, TF-IDF 1-3-grams, logistic regression; retrained with reviewed lines |
| 6. AI review | `sca/ai/providers.py`, `sca/ai/llm.py`, `sca/ai/agent.py` | OpenAI-compatible and Anthropic APIs or Ollama over `urllib`; JSON-only prompts; deep scan with second-pass verification; SQLite answer cache; secret masking. The AI auditor (`AuditSession`) works on a finished scan with tools through a provider-neutral JSON protocol |
| 7. Assess | `sca/scoring.py`, `sca/flutter/inventory.py`, `sca/keyrisk.py` | Confirmed/probable tier, strict mode, risk 0-10, exponential project score 0-100, grade A-F. The static inventory retains original server addresses, API calls, paths, keys and configuration for local previews; analysis/AI and CLI representations remain masked. Static inventory extraction contacts no services. Each key gets a danger 0-10 with its kinds of damage; the read-only live test of a key runs only when you ask for it in the web interface (`urllib`, no redirects, 15 s timeout; AWS with a SigV4-signed STS request) |
| 8. Store and report | `sca/storage.py`, `sca/report/` | SQLite, pandas, self-contained HTML, fpdf2 (PDF), JSON, SARIF 2.1.0 |
| 9. Learn | `sca/learn/` | LLM-written rules as JSON, 9 automatic checks, regex sandbox in a killable child process, human approval, YAML rule store |

### The learning loop

1. **Discover.** The AI deep scan reads whole files and reports weaknesses that no rule
   found. A second, separate request must confirm each one.
2. **Propose.** For each confirmed discovery the model writes a detection rule (a regular
   expression with examples) as strict JSON. For each false positive it writes a narrow
   exclusion instead.
3. **Validate.** Nine automatic checks: the pattern compiles, finishes on stress input
   (it runs in a separate process that is killed on timeout), is specific, matches the line
   it was learned from, matches its vulnerable examples and none of its safe ones, matches
   nothing in the known-safe corpus, does not flag an implausible share of the project, and
   is not a duplicate. On failure the reasons go back to the model once for a correction.
4. **Approve.** A validated candidate waits in **AI Lab → Learning** (the Learning tab of
   the classic dashboard). Nothing is active until a person approves it. (In the AI auditor
   the user can also allow it to turn on a rule that passed every check and has evidence in
   the project.)
5. **Use.** The approved rule is written to `learned/rules.yaml`. The next scan finds that
   weakness statically: fast, offline, with no AI call.
6. **Track.** Every "real" / "false positive" review adjusts the confidence of the rule
   behind the finding. A rule that keeps producing false positives is quarantined.

To keep learning until a round finds nothing new, and to fill the gaps of every language:

```bash
python -m sca learn path/to/project --rounds 5 --auto-approve
python -m sca learn --bootstrap all      # one candidate rule per missing (language, weakness)
python -m sca coverage                   # rules per language and weakness
```

`--auto-approve` activates only validated rules learned from real code; exclusions and
bootstrap rules always wait for a person. Without it the loop stops after one round and
waits for your approval.

**The demonstration weakness.** The vulnerable sample keeps one weakness that the static
rules miss on purpose, so that the loop has something to learn:
`parse_str($_SERVER['QUERY_STRING']); // [P18]` in `samples/vulnerable_app/index.php`
(CWE-621, marked *hard*: `parse_str` without a result array overwrites variables). When a
deep scan reports it, the model writes a rule for it; a rule that passes the nine checks
and is approved finds the line statically in the next scan. (Earlier versions used an unchecked C
`memcpy` [C10] for this; the C samples were removed with the C/C++ support.)

![Learning loop](docs/images/learning-loop.png)

**AI Lab → Learning** in the web interface (here with no proposed rule waiting; the three
ways to teach the analyzer are at the top, the coverage map at the bottom):

![AI Lab → Learning](docs/images/learning.png)

### The AI auditor

![AI Lab → Auditor](docs/images/ui-auditor.png)

**AI Lab → Auditor** (`sca/ai/agent.py`, `AuditSession`) gives the model a finished scan and
the analyzer's tools: overview, list and get findings, list and read files, search code, the
API and key inventory, app facts, test a regular expression, check and propose rules, set
verdicts and add findings. The protocol is plain JSON over `chat_json` (one tool call or the
final answer per step), so it works with Ollama, OpenAI-compatible servers and the Claude
API alike. The number of steps is bounded, the model sees only the files of the scan with
every detected secret masked, regular expressions run in the sandbox, and everything a tool
returns is treated as untrusted data. Changing verdicts, adding findings and activating rules
each need a permission of the user; a rule is activated only when it passed validation.
Tests: `tests/test_ai_agent.py`.

### The rule set: built in, imported, learned, your own

The tool ships 632 rules: 267 built in and 365 imported, or 295 pattern rules and 337
secret rules (`kind: secret`); 605 are enabled by default. The catalog and default
activation counts are generated from the current YAML files in
[docs/RULES.md](docs/RULES.md), alongside 52 structural Flutter/Android checks.
The [2026-11-27 upstream review](docs/UPSTREAM_RULES_2026_11_27.md) records pinned GitHub
sources, licensed imports, validation, and rules deliberately not converted. Local rule
overrides can change activation counts; they are not the shipped defaults.

| Origin | Location |
|---|---|
| Project rules, including Android, Dart and client libraries | `sca/rules/*.yaml` |
| Keys of AI providers (15 secret rules) | `sca/rules/ai_keys.yaml` |
| Contextual maps/service keys (6 secret rules, including SambaNova) | `sca/rules/maps_service_keys.yaml` |
| Microsoft DevSkim patterns | `sca/rules/imported/devskim.yaml` |
| Gitleaks credential formats and compatible boundary handling | `sca/rules/imported/gitleaks*.yaml` |
| Betterleaks provider formats and contextual credential patterns | `sca/rules/imported/betterleaks*.yaml` |
| Narrow adaptations of GitHub CodeQL Android checks | `sca/rules/imported/codeql_android*.yaml` |
| Approved learned rules and user rules | `learned/rules.yaml`, `learned/custom.yaml` |

**Historical DevSkim and Gitleaks import checks (2026-11-11).** `tools/import_rules.py` converts each rule and keeps
it only if it compiles in Python, finishes on stress input, passes its own examples and is
silent on the known-safe samples. 78 of the 378 source rules were left out (multi-line
conditions, unsupported languages, failed checks). The rest were run on 2.38 million code
lines of 21 well-known open-source projects; rules that DevSkim marks as "manual review",
that fired often, or whose matches were read by hand and found harmless ship **disabled**,
each with the reason. The full record is `evaluation/import_report.json`.

**Full control.** On the **Rules** page (the Rules tab of the classic dashboard), or with
`python -m sca rules ...`:

```bash
python -m sca rules catalog --lang php          # every rule for a language
python -m sca rules show DEVSKIM-DS425000       # one rule, with its source and licence
python -m sca rules disable JS-EVAL-001         # switch off (enable = on again)
python -m sca rules enable --origin imported --lang java   # every rule matching the filters
python -m sca rules edit PHP-SQLI-001 --set severity=medium --set confidence=0.5
python -m sca rules reset PHP-SQLI-001          # undo your changes to a shipped rule
python -m sca rules template > my-rule.yaml     # an empty rule to fill in
python -m sca rules new my-rule.yaml            # add your own rule (checked first)
python -m sca rules test MY-RULE-001 path/      # which lines does it mark?
python -m sca rules export --origin custom -o my-rules.yaml
```

A rule can also carry a context condition (`near` / `within`: the pattern counts only if
another expression matches a neighbouring line) or be a sink rule (`requires_taint`: it
stays silent unless user input is traced to the line). Both keep rules that name a common
function from flooding a report.

A rule that ships with the tool is never rewritten: your change goes to
`learned/edits.yaml`, survives an update, and can be undone. A new rule is refused if a
field is invalid, the expression does not compile or is dangerously slow, or the rule fails
one of its own examples; it only gets a warning if it matches everyday or known-safe code.

![Where rules come from and how you control them](docs/images/rules.png)

### Fewer false alarms

No static analyzer can guarantee zero false alarms; deciding whether arbitrary code is
vulnerable is undecidable in general. What the tool does instead:

| Layer | Effect |
|---|---|
| Exclusions and sanitizer lists in the rules | safe variants are not reported |
| Taint tracing (AST for Python, taint-lite for JavaScript/TypeScript, PHP, Java/Kotlin and Dart) | separates "user input reaches this line" from "a pattern matched" |
| Several engines + noisy-OR | agreement raises confidence |
| AI review with a second-pass check | false positives are labelled, AI discoveries need confirmation |
| Your reviews | dismissed findings stay dismissed; noisy rules lose confidence and are quarantined; exclusions are learned |
| Test code | findings in `tests/`, `test_*.py`, `*.spec.js` get a lower confidence and are never auto-confirmed; `--skip-tests` leaves them out |
| **Strict mode** | only findings backed by independent evidence are counted; the rest move to *Needs review* |

A finding is *confirmed* by your review, by the AI review, or by a traced flow of user input. Agreement between engines (or a single high-confidence rule) confirms only weaknesses that are a property of the line itself, such as a weak algorithm or a hard-coded key. For the injection family it does not: two engines that both notice a call to `pickle.loads()` have seen the same thing, and neither has shown that attacker data reaches it.

## Flutter and Android apps

The same scan works on a Flutter, Java or Kotlin Android **source project** and on a
**built Android package** (`.apk`, `.aab`, `.apks`, `.xapk`, `.apkm`). Full description:
[docs/FLUTTER.md](docs/FLUTTER.md).

- **Source project.** 47 Dart pattern rules (TLS, cleartext traffic, WebView settings, plain
  and world-readable storage, SQL built from strings, weak cryptography and seeded random
  numbers, logging of secrets, deep links, commands, reflection, paths) and 2 Dart credential
  formats, input tracing for Dart, 5 rules for CI scripts, Firebase rules and the web page,
  and 52 structural checks that parse `AndroidManifest.xml`, the network security config,
  FileProvider paths, the Gradle release build, `key.properties`, keystores, `Info.plist`,
  `pubspec.yaml` and `pubspec.lock` (25 curated advisories for 23 Pub packages, 16
  discontinued packages). An Android library module gets only its component, permission and
  link checks, product-flavor source sets count as release, and the platform folders of a
  Flutter plugin are not audited as an app.
- **Java and Kotlin.** Rules cover unsafe WebView settings, mutable pending intents, broad
  file access, sensitive logging and storage, weak cryptography, and credentials in
  Android resources and Gradle configuration. Typed and multiline literal assignments and
  unquoted YAML/properties/INI credentials are also checked. Previews and downloads in the interface
  retain original evidence; detected credentials are masked in AI inputs and the CLI.
- **App package.** Decoded in pure Python, with no Android SDK: the binary manifest and
  resources, the DEX strings, the signing certificates, and the Flutter parts. A debug build
  ships its Dart source in `kernel_blob.bin`, which is recovered and scanned like source code;
  a release build ships an AOT snapshot in `libapp.so`, whose strings, build mode, Dart
  version, obfuscation and package names are read. Findings point at a line of a decoded
  file (the manifest is written one attribute per line), and app facts go into every report.
  JADX can recover Java-like code from both Java and Kotlin bytecode. Optimized builds,
  obfuscation and Flutter AOT compilation affect how much code and metadata are recoverable.
- **API and key inventory.** After each scan of an app or project, the tool lists every
  server address (with its service: Firebase, Supabase, AWS, Stripe ... or the app's own
  server), the HTTP, WebSocket and GraphQL calls in code, the API paths kept as texts, the
  keys and tokens (with review guidance; the keys of AI providers are named and get their
  own advice), service identifiers such as the
  Firebase project, and `.env` entries, each with all its places. Alerts point out secret
  keys in the package, `http://` addresses, test servers and tunnels, keys in addresses,
  webhooks and bot tokens. Addresses are only read, never contacted (the opt-in **Test all
  keys** button is separate; see [Keys: danger, damage and live test](#keys-danger-damage-and-live-test)).
  Keys hidden in compiled Dart strings, DEX strings, string resources, assets and a bundled
  `.env` are each reported once. It is in the web interface (*APIs & keys*), in the reports,
  and in `python -m sca flutter apis`. Details:
  [docs/FLUTTER.md](docs/FLUTTER.md#7-api-and-key-inventory).
- **Optional tools.** With `--apk-tools`, jadx decompiles the app's own classes and
  apksigner verifies the signature, when they are installed.
- **Decoded files.** After a local package scan, filter the recovered files by name and browse
  their numbered lines (**Decoded files** tab). In **APIs & keys**, each place of a key opens
  that file at its line (in the classic dashboard: **Open decoded location**). Previews hide
  text literals and detected credentials and are kept in the current session.
- **Mobile taxonomy.** Findings of a mobile target also carry an OWASP Mobile Top 10 (2024)
  risk and a MASVS group, mapped from the CWE (the project's own mapping).

```bash
python -m sca flutter info app-release.apk                  # the facts of a package or project
python -m sca flutter deps path/to/flutter_app              # Dart packages and known advisories
python -m sca flutter apis app-release.apk                  # server addresses, API calls, keys, alerts
python -m sca flutter decode app-release.apk --out decoded  # every decoded file + facts.json
python -m sca flutter tools                                 # which optional tools are installed
python -m sca scan app-release.apk --apk-tools              # also jadx and apksigner
python -m sca scan path/to/project --no-flutter             # without the Flutter/Android checks, app facts and inventory
```

## Measured results

`python evaluation/evaluate.py` scans the labelled samples and compares the output with
`samples/ground_truth.json` (64 labelled vulnerabilities, 4 of them marked hard, 17 safe
decoy lines, and a second folder with no vulnerabilities at all). Full output:
[evaluation/results.md](evaluation/results.md).

| Configuration | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Bandit only (Python baseline) | 15 | 3 | 49 | 0.833 | 0.234 | 0.366 |
| Pattern rules + secrets | 44 | 2 | 20 | 0.957 | 0.688 | 0.800 |
| + Python AST taint engine | 61 | 2 | 3 | 0.968 | 0.953 | 0.961 |
| All static engines | 61 | 5 | 3 | 0.924 | 0.953 | 0.938 |
| All static, strict mode (confirmed only) | 42 | 0 | 22 | 1.000 | 0.656 | 0.792 |

Read these numbers with care:

- The samples were written together with the tool, and some heuristics were adjusted while
  looking at them. They show that the pipeline works, not how it performs on unseen code.
- The C sample (`parser.c`, `safe.c`) was removed with the C/C++ support, so these numbers
  are not comparable with those of earlier versions (71 labelled vulnerabilities, 21 decoys).
- Strict mode reached zero false positives **on these samples** by giving up about a third
  of the recall: the 19 real findings it set aside are in *Needs review*, not lost. An AI
  review is what moves them back; that experiment needs your API key and is described in
  the guide.
- The three misses of the normal mode are a missing ownership check (IDOR, `app.py:142`),
  `parse_str` without a result array (`index.php:38`, the weakness kept for the learning
  demonstration) and prototype pollution in a recursive merge (`server.js:72`). They are
  what the AI deep scan and the learning loop are for. The password passed as a positional
  argument, missed before, is now found by the new secrets format `SECRET-DBCONNECT-001`
  (a password given to `mysqli_connect`, `new PDO` or `new mysqli`).
- The five false positives: two PHP rules on the safe sample (a file inclusion with a
  variable path, MD5/SHA-1) and three Bandit reports (`shell=True`, a URL taken for a
  password, and `random` on a decoy line of the vulnerable sample that uses it for a banner).
- Bandit's hard-coded password test reports placeholders such as 'Enter your password';
  the tool now drops those as its own secrets engine does, which also changes the Bandit
  baseline row.

### Flutter and Android apps

`python evaluation/flutter_eval.py` (full output in
[evaluation/flutter_results.md](evaluation/flutter_results.md)); static engines only.

| Measurement | Result |
|---|---|
| Flutter samples, all static engines (60 labelled weaknesses, 5 decoys, plus a safe app) | precision 1.000, recall 0.983, F1 0.992 (59 TP, 0 FP, 1 FN) |
| Same, pattern rules and secrets without the Flutter checks | precision 1.000, recall 0.550 |
| Same, strict mode | precision 1.000, recall 0.233 |
| [DVMA](https://github.com/cpeoples/dvma), 218 modules, module-level recall | 26 (11.9%); code-level categories 26.2%, authorization/IPC 10.0%, AI and runtime 4.3% |
| [Ostorlab Insecure Flutter](https://github.com/Ostorlab/ostorlab_insecure_ios_app), 16 files | 15 found (93.8%) |
| [DVFA](https://github.com/Schmiemandev/dvfa), 10 challenges | 5 found (50%), 5 of the 7 not marked hard |
| Probe app built with Flutter 3.44.8: planted weaknesses still found | source 16/16, debug APK 16/16, release APK 14/16, obfuscated 14/16, AAB 14/16 |
| API probe app (`samples/flutter_api_probe`, 25 items): items the API and key inventory lists | source 21/21, debug APK 22/22, release APK 24/24, obfuscated 24/24 |

Read these numbers with care: the samples and the probe apps were written with the tool.
The labs were not, but their truth files (`evaluation/flutter_truth/`) were written for this
evaluation from each lab's documentation. Ostorlab rose from 10 to 15 of 16 with four Dart
rules written after its misses were known, so for those five files it is no longer an
unseen test. Most DVMA modules are authorization, IPC, AI-agent or runtime-defence
weaknesses that no static pattern can see. The two weaknesses lost in release builds (a TLS
callback that accepts every certificate, a token written to the log) are code structure,
which survives only as machine code; strings, the manifest, resources, assets and the
signature survive every build mode.

The one sample weakness still missed is an access token in the query of a URL (CWE-598);
the inventory raises an alert for it, but no rule reports it as a finding. A secret in a
`.env` file, missed before, is now found because the secrets engine reads unquoted
`NAME=value` lines. The release builds of the API probe list more keys than its source (10
against 5), because the compiler joins the keys written there in parts; obfuscation changes
nothing in the inventory.

### On the OWASP Benchmark (test cases not written with the tool)

The [OWASP Benchmark](https://owasp.org/www-project-benchmark/) is a public set of small
programs, each with one planted weakness; about half are real and half only look alike.
`score = TPR - FPR`: 0 is no better than guessing, 1 is perfect. Static engines only, no AI.
Reproduce with `python evaluation/owasp_benchmark.py BenchmarkJava BenchmarkPython`;
full per-category tables are in [evaluation/owasp_benchmark.md](evaluation/owasp_benchmark.md).

| Benchmark | Version of the tool | Found (TPR) | False alarms (FPR) | Score | Strict mode score |
|---|---|---:|---:|---:|---:|
| Java, 2,740 cases | 1.2.0, first run | 24% | 8% | +0.16 | +0.02 |
| Java, 2,740 cases | 1.3.0 | 84% | 40% | **+0.44** | +0.22 |
| Java, the 1,370 cases never looked at | 1.3.0 | 86% | 40% | +0.46 | +0.24 |
| Python, 1,230 cases | 1.2.0, first run | 53% | 31% | +0.22 | +0.25 |
| Python, 1,230 cases | 1.3.0 | 80% | 37% | **+0.43** | +0.33 |
| Python, the 615 cases never looked at | 1.3.0 | 80% | 38% | +0.42 | +0.28 |

How to read it:

- The first run is the honest starting point: the tool had never seen these programs, and
  it scored far below its result on its own samples. Whole weakness types were missing
  (Java: weak randomness, insecure cookies, LDAP, XPath, and every injection whose input is
  read on an earlier line; Python: LDAP, XPath, XXE, cookies, session data).
- Version 1.3 added them, looking only at the odd-numbered cases. The even-numbered cases
  were never looked at and score the same, but the cases of one category are generated from
  shared templates, so that half is a weaker check than a different benchmark would be.
- Weaknesses that are visible on one line score high (weak cipher, weak random, insecure
  cookie: +1.00 in Java). Injection categories stay low (Java SQL injection +0.01, path
  traversal +0.06): there the safe cases differ from the real ones only in how data flows
  through maps, lists, helper classes and reflection, which line rules with simple input
  tracing cannot follow. A real data-flow engine for Java is the main missing piece.
- A false-alarm rate of 37-40% on this benchmark is high. The benchmark is built to
  provoke exactly that; on mature real code the tool is much quieter (next table).

### On deliberately vulnerable projects written by others

Eight public training applications, one per language family, were scanned with the static
engines and then audited by hand: every intended vulnerability of each project was looked
up in its own documentation and code, and marked found or missed. The misses were used to
improve the tool (version 1.4): JSP and EJS pages are scanned, the JavaScript rules also
run inside the `<script>` code of pages, rules were added, and new sink rules fire when
input reaches a redirect, file, URL or page through a variable. (Version 1.4 also scanned
ASP.NET pages and added Go, Ruby, C# and C/C++ rules and memory checks; those were removed
when the platform was focused on Android and the popular web stacks.)

The table keeps the four labs whose languages the platform still targets. The other four
(Damn Vulnerable C Program, govwa, railsgoat and WebGoat.NET: C, Go, Ruby and C#) were
dropped, because the platform no longer targets those languages.

| Project (language) | Intended vulnerabilities found, 1.3 | 1.4 |
|---|---:|---:|
| DVWA (PHP) | 5 / 19 | **9 / 19** |
| dvna (Node.js) | 4 / 19 | **9 / 19** |
| JavaVulnerableLab (Java, JSP) | 4 / 51 | **18 / 51** |
| pygoat (Python, Django) | 20 / 48 | **22 / 48** |
| **These four** | **33 / 137 (24%)** | **58 / 137 (42%)** |

(All eight labs as measured in 1.4: 48 / 227 (21%) in 1.3 and 102 / 227 (45%) in 1.4. These
labs were not re-audited by hand after the changes of the focused version.)

Read these numbers with care:

- The improvements were made while looking at these projects, so they are not an unseen
  test any more. They show what the tool can now recognise, not how it performs on code
  it has never seen.
- About half of the remaining misses cannot be found by static rules at all: missing
  access checks (IDOR), CSRF, brute force, business logic, trusting values that a client
  can change, and outdated libraries (log4j, mathjs versions). They need the AI deep scan,
  a dependency scanner or a person.
- Most of the rest are flows across functions or files (in the 1.4 audit for example
  WebForms code-behind of WebGoat.NET that passes a text box value through a data-access
  class).
- Historical (1.4): the C/C++ memory checks reported nothing on 42,627 lines of mature C
  (cJSON, sds, kilo, libyaml). They were removed together with the C/C++ support.

### Noise check on real code

The static engines were also run on the source of four widely reviewed libraries. These are
not labelled, so no precision or recall can be computed from them; mature libraries are
expected to contain few real vulnerabilities, so the number of *confirmed* findings is a
rough indicator of how noisy strict mode is.

| Library | Files | Lines | Time | Findings | In test code | Confirmed |
|---|---:|---:|---:|---:|---:|---:|
| pandas 3.0.5 | 1,422 | 636,043 | 92 s | 110 | 79 | 0 |
| scikit-learn 1.9.1 | 688 | 389,923 | 47 s | 70 | 54 | 1 |
| streamlit 1.67.0 | 735 | 149,134 | 16 s | 11 | 0 | 0 |
| bandit 1.9.4 | 70 | 11,235 | 2 s | 13 | 0 | 0 |

Measured with version 1.3.0, all rules included. One confirmed finding in 1.19 million
lines (MD5 used for a dataset checksum). An earlier version of this run is
also what showed that the first version of the "two engines agree" rule was too generous:
it marked 56 findings in pandas as confirmed, mostly `pickle.loads` and `eval` in tests.
The rule was tightened as described under *Fewer false alarms*.

The effect of the 253 imported active rules alone was measured on three large projects,
before and after the import (static engines without Bandit):

| Project | Code lines | Findings before → after | Confirmed before → after | Time before → after |
|---|---:|---:|---:|---:|
| redis | 346,353 | 199 → 216 | 2 → 2 | 15 s → 22 s |
| laravel/framework | 373,034 | 394 → 398 | 0 → 0 | 15 s → 22 s |
| django | 449,759 | 496 → 496 | 5 → 5 | 27 s → 36 s |

The import added 21 probable findings in 1.17 million lines, no confirmed ones, and made a
scan about 40% slower. On the labelled samples of that time the precision and recall did
not change. (Historical measurement: redis is C code, which the platform no longer scans,
and the imported rules have changed since; see [docs/RULES.md](docs/RULES.md).)

## What was and was not tested

- Version 1.5, before the focused language set (Linux and Windows through GitHub Actions,
  Python 3.10 and 3.12; locally 3.13): 1,394 automated tests covering every engine, the
  pipeline, reports, the dashboard
  (including the learn-and-approve flow, the Rules tab and the Guide tab in both
  languages), the provider clients, the configuration command, the learning loop, feedback,
  quarantine, strict mode, the imported rules, rule management, the evaluation scripts, and
  every decoder of the app module against synthetic and deliberately malformed packages.
  The last full run of that version on Windows (Python 3.12), with the real APKs, the probe
  builds and jadx available: all 1,394 passed. Without them pytest skips the tests that need
  them (next point). The Streamlit dashboard was also driven through every tab in a real
  browser, in both languages.
- The focused version: pytest collects 2,677 tests. New among them are the stack detection
  (`tests/test_stack.py`), the 64 new Kotlin, Laravel, Express and Next.js rules on their
  own examples, on realistic files of each stack and for speed on long adversarial lines
  (`tests/test_stack_rules.py`), the AI auditor (`tests/test_ai_agent.py`, with a scripted
  model) and the web server with its JSON API (`tests/test_web_api.py`: token, Host and
  Origin checks, body limits, scans, reviews, files, reports, history, rules, learning, the
  AI settings, the auditor, the key tests with the services replaced by stubs, hosted mode).
  The React front-end has a type check (`npm run check`); there are no automated browser
  tests of its pages. A full run of this tree is not recorded in this document.
- App packages: the decoders were checked against real APKs and app bundles built with
  Flutter 3.44.8 (debug, release, obfuscated release, AAB) and compared with the output of
  `aapt2` and `apksigner`. Tests that need these packages, or jadx, run only when
  `SCA_FLUTTER_APK_DIR`, `SCA_FLUTTER_PROBE_DIR`, `SCA_FLUTTER_API_DIR` or `SCA_JADX` is set. The built packages
  were only decoded, never installed or run. iOS packages (`.ipa`) are not supported.
- **No real AI service was called.** The provider clients, the learning loop and the AI
  auditor were tested against local scripted servers or models that imitate the Ollama,
  OpenAI and Anthropic HTTP formats. The request format for the Claude API was checked against its current
  documentation; the other providers' addresses and formats are from their public
  documentation and were not exercised. The quality of reviews and of learned rules depends
  on the model you connect and is yours to measure.
- Gitleaks 8.30.1 and Opengrep 2.1.0 were run on Windows against retained decoded text
  from all twelve supplied applications and source samples. See the pinned tools,
  actual differences and partial parse diagnostics in [external validation](docs/EXTERNAL_ENGINES.md).
- Imported rules: each one passed the automatic checks and the noise measurement, but they
  were not each proven against real vulnerabilities or real leaked keys.
- The built-in engines do not depend on optional external executables. Semgrep itself
  was not run in this Windows experiment; Opengrep used the compatible adapter.
- "Download and run" was checked from a fresh clone of the repository in a new virtual
  environment on Linux: installation, a scan with all four report formats, the command
  line and the dashboard in a browser. Version 1.4 was checked the same way on Windows 11
  (Python 3.12), including the live scan log in both languages.
- Version 1.4 was measured on eight vulnerable projects written by others (table above,
  audited by hand) and, for noise, on four mature C libraries (cJSON, sds, kilo, libyaml:
  42,627 lines) where the C/C++ memory checks of that version reported nothing. (C/C++
  support has been removed since; the four labs of the remaining languages were not
  audited again.)
- The live key tests (**Test all keys**) were tested only with the services replaced by
  stubs: `tests/test_key_risk.py` gives every provider check a fake opener (the address, the
  way the key is sent, the status for each HTTP answer, the signed AWS request, the danger
  and the results kept in the history), and `tests/test_web_api.py` runs the one-button job
  with the provider, Google, token and Firebase checks stubbed. No real provider was contacted by the tests, so whether each
  provider still answers as its documentation says was not checked.
  `tests/test_mobile_keys.py` builds an APK with fake keys hidden in compiled Dart strings,
  DEX strings, string resources, assets and a bundled `.env`, and checks that each is found
  once, named, masked and assessed.
- `experiments/train_codebert.py` is an optional script that was not executed.

## Limits

- Static analysis cannot prove that code is secure, and it cannot be free of false alarms.
- The platform analyses Android (APK, AAB, split APKs, Java, Kotlin, Flutter/Dart) and the
  web stacks Node.js/JavaScript/TypeScript, Python and PHP only. C/C++, C#/ASP.NET, Go,
  Ruby, Rust, Swift, PowerShell, Shell, Lua, Perl, Elixir, Scala, Groovy and SQL code is no
  longer analysed: shell scripts and SQL files are read for secrets only, and build scripts
  (`*.sh`) get only the Flutter build rules that name them; files of the other languages
  are not read.
- Stack detection reads manifests and file names only; it recognises a framework, it does
  not prove which code paths use it. A project without a manifest is still scanned by its
  file types.
- Python data flow is followed across functions one call deep and within one file. Other
  languages are checked line by line, with a heuristic tracer for user input.
- Access control (IDOR), CSRF, business logic and outdated dependencies are not found by
  the static engines; they need the AI deep scan, a dependency scanner or a person. The
  exception is Dart: `pubspec.lock` is checked against a curated, offline list of Pub
  advisories.
- A release app is read through its strings, not its machine code, so weaknesses that are
  code structure (a certificate callback, data flowing into a log) are found only in the
  source or in a debug build. There is no Dart data-flow engine and no analysis across Dart
  and Kotlin/Java platform channels. The score of an app package counts only its decoded,
  recovered and decompiled lines (not the strings dumps), so release APKs often score low
  from a few findings; compare them by their findings. The API and key inventory only reads
  addresses. Whether a key still works is tested only when you press **Test all keys** in
  the web interface and confirm the consent dialog (off in hosted mode); the danger of a key
  is this tool's estimate from the provider, the place and the test result; the probes are
  read-only and their limits are in [docs/GOOGLE_KEY_VERIFICATION.md](docs/GOOGLE_KEY_VERIFICATION.md)
  and [docs/FIREBASE_ACCESS_CHECK.md](docs/FIREBASE_ACCESS_CHECK.md): a denied request
  does not prove that a key or a database is safe. More limits of the app module are in
  [docs/FLUTTER.md](docs/FLUTTER.md#10-limits).
- The AI auditor is bounded in steps and sees only the scan, but its answers are those of
  the connected model. A verdict it sets (only with your permission) is stored like your
  own review and is applied again in later scans; the finding keeps the model's name and
  reason. It never overrides a verdict you set. A finding it adds carries the engine `llm`.
- A learned rule is a single-line regular expression. It cannot express multi-line or
  data-flow conditions; such weaknesses remain the job of the AI deep scan.
- AI answers can be wrong in both directions. The design assumes this: nothing an AI says is
  acted on without validation, and nothing is ever deleted on its word.
- The security score is a heuristic of this tool, not an official CVSS score.

`samples/vulnerable_app`, `samples/flutter_vulnerable_app`, `samples/flutter_apk_probe` and
`samples/flutter_api_probe` are intentionally insecure and exist only as test input. Never
deploy them, and never install or publish packages built from them.

## Project layout

```
app.py                 the classic Streamlit dashboard (python -m sca ui --classic)
run.bat / run.sh       one-click launchers (start the web interface)
web/                   React + TypeScript front-end of the web interface (Vite); built into
                       sca/web/static, see web/README.md
sca/
  __main__.py          command line: scan, config, learn, rules, feedback, coverage, flutter,
                       ui, ...
  web/                 the web interface server (standard library only): routes, JSON API
                       (api_*.py), background jobs, guide pages, static/ (the built front-end)
  pipeline.py          runs every stage in order
  walker.py            file discovery, language detection, secret masking
  stack.py             stack detection from manifests and file names (detect)
  review.py            the reviewer's decision on one finding (web interface and AI auditor)
  google_key_check.py, token_check.py, firebase_check.py
                       the opt-in live key tests
  keyrisk.py           the provider catalog, the read-only live check of each provider and
                       the danger 0-10 and damage of every key
  engines/             rules_engine, python_ast, taint_lite, secrets, external
  rules/               built-in YAML rules: javascript, php, java, kotlin, android, dart,
                       flutter, ai_keys, library_clients, library_security, other
  rules/imported/      rules converted from DevSkim, Gitleaks, Betterleaks and CodeQL Android
                       checks, with source and licence
  flutter/             app packages and Flutter/Android projects: decoders (zipread, axml,
                       aabproto, arsc, dex, signing, kernel, snapshot), pubspec audit and
                       advisories, loaders (apk, project), checks, inventory (API and key
                       inventory), optional tools
  rulebook.py          rule management: list, check, create, edit, enable, reset, export
  ui/                  the classic dashboard's splash and introduction pages, Rules tab,
                       Guide tab, app panel; texts (EN + AR) shared with the web Guide
  merge.py             deduplication and noisy-OR confidence
  cwe.py               CWE + OWASP knowledge base (English and Arabic), OWASP Mobile and MASVS
  ai/                  providers (API clients), llm (prompts), agent (the AI auditor),
                       classifier (ML), seed_corpus
  learn/               propose, sandbox, validate, store, feedback, loop
  scoring.py           confirmed/probable tier, risk score, project score, grade
  storage.py           SQLite: history, LLM cache, reviews, rule candidates
  report/              HTML, PDF, SARIF, JSON
learned/               learned rules, your own rules, your edits and exclusions (YAML)
tools/                 import_rules.py (import and vet open-source rules), build_docs.py,
                       build_diagrams.py (draws the diagrams as SVG, --png for PNG),
                       ui_screenshots.py (screenshots of the web interface),
                       build_flutter_apks.py (builds the probe apps into APKs and an AAB),
                       build_pdf.py (renders docs/SUPERVISOR_AR.md as the PDF; needs
                       Playwright, rerun it after every change to the .md)
samples/               vulnerable_app, safe_app, ground_truth.json; flutter_vulnerable_app,
                       flutter_safe_app, flutter_ground_truth.json, flutter_apk_probe,
                       flutter_api_probe
infected_project/      15 training labs: sources and licences, fetch_labs.py, scan_labs.py,
                       RESULTS.md, REVIEW.md (the labs themselves are downloaded, not stored)
evaluation/            evaluate.py, results.md, owasp_benchmark.py and .md, import_report.json,
                       flutter_eval.py, flutter_results.md, flutter_truth/ (truth files of
                       the labs and the probe apps)
tests/                 regression tests for scanners, loaders, evidence, archives and UI
docs/                  supervisor document, Arabic guide, rules guide, Flutter guide (EN + AR),
                       illustrated walk-through, thesis outline, architecture, web API
                       (WEB_API.md), key test notes, diagrams/ (how the diagrams are drawn)
                       and images/ (diagrams as SVG and PNG, screenshots)
experiments/           optional CodeBERT fine-tuning script (not executed)
```

## Android runtime analysis

The **Runtime** tab of a scan result (the Runtime analysis tab of the classic dashboard) records real URLs, credential candidates and key material from a connected Android lab, with full values, event evidence, source correlation and archived sessions. See [setup, coverage and Windows instructions](docs/DYNAMIC_ANALYSIS.md). Docker is optional. Runtime observations are separate from static vulnerability findings.

## Evidence and validation update — 2026-11-27

See [the reproducible corpus review](docs/VALIDATION_2026_11_27.md) for independent
APK inspection, pipeline comparisons, regression fixes and measured limits. Literal URLs,
URL templates and runtime observations are distinct evidence types. Values resolved from
Android resources link to their definition; configuration and `.env` rows also open the
side preview. An SDK identifier or credential-shaped value is not proof of exploitability.

Raw APKs, decompiled application contents, original credentials and local capture archives
remain in the local `data/` directory. The repository contains implementation, reproducible
audit tools, isolated regression fixtures and aggregate validation results.

## License

MIT. See [LICENSE](LICENSE). The imported rules come from DevSkim and Gitleaks, both MIT;
their notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
