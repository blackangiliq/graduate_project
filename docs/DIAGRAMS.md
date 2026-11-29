# The diagrams, explained

These 8 diagrams explain the project from the general picture to the details. Each has an English and an Arabic version (`docs/images/<name>.png` and `<name>.ar.png`, with the SVG files `<name>.svg` and `<name>.ar.svg`), drawn by `tools/build_diagrams.py` (see [diagrams/README.md](diagrams/README.md)). The same explanations are shown on the Guide page of the web interface. The Arabic walk-through with a worked numeric example is in [DIAGRAMS_AR.md](DIAGRAMS_AR.md).

## 1. The whole project on one page

Read it from top to bottom. The **ways in** are the web interface (React: New scan, Results, Rules, AI Lab, History and Guide, in English and Arabic, light and dark), the command line and the classic Streamlit dashboard. The web interface talks to the **local web server and its JSON API** (sca/web), which listens on 127.0.0.1 only, checks a token, the Host and the Origin of every request, and runs scans, key tests, learning and the AI audit as background jobs. The middle row is the analysis: the **stack is recognised** (Android, Kotlin, Flutter, APK/AAB, Next.js, Express, Laravel, Django ...), the **pipeline** runs the rules, the secrets engine (known key formats, rules and entropy), input tracing, the Python AST engine and the app checks, and **Keys and APIs** lists every key and address, tests each key read-only when you ask and gives it a danger from 0 to 10 and its kinds of damage, kept with the scan. Below, the optional **AI** reviews findings, runs the deep scan, audits the scan with the analyzer's tools and writes rules that must pass every check, while **your reviews** (Real weakness / False alarm) are remembered for later scans, set the confidence of each rule, and new rules wait for your approval. Everything ends in the **results**: grade and score, OWASP Top 10, Mobile Top 10 and MASVS, the reports (HTML, PDF, SARIF, JSON) and the history (SQLite), which also keeps the key test results.

![1. The whole project on one page](images/overview.png)

Arabic version: [images/overview.ar.png](images/overview.ar.png) · SVG: [images/overview.svg](images/overview.svg)

## 2. How to use it, step by step

The path of a user in eight steps. **1. Start**: python -m sca ui (or run.bat / run.sh) opens the browser. **2. Choose** a project folder, an APK or AAB, a ZIP, or drop the files on the page; the stack is recognised at once. **3. Analyze**: one button, the settings are optional; the progress is shown step by step and your code is never run. **4. Read the findings**, the highest risk first, with the code, why it matters and the fix, and mark each one *Real weakness* or *False alarm*. **5. Test the keys**: one button, after your consent; does each key work, how dangerous is it, what damage can it do, kept with the scan. **6. Ask the AI auditor**: it reads the report and the code, checks findings and proposes rules. **7. Approve the new rules** on the Rules page or in AI Lab → Learning. **8. Share the report**: HTML, PDF, SARIF for GitHub, JSON. Steps 5 to 7 are optional, and 6 and 7 need an AI provider (AI Lab → AI provider, an API key or a local Ollama model). The next scan is better than the previous one, because the approved rules are active and your reviews are remembered.

![2. How to use it, step by step](images/usage.png)

Arabic version: [images/usage.ar.png](images/usage.ar.png) · SVG: [images/usage.svg](images/usage.svg)

## 3. Every stage of a scan

The stages of one scan, in order. **0. Recognise** the stack from manifests and file names (package.json, composer.json, build.gradle, pubspec.yaml, requirements.txt ...). **1. Collect** the files of the code languages and file types the tool reads (os.walk and an extension map); an APK or AAB is decoded instead into virtual files: DEX strings, resources and the strings of the compiled Dart code. **2. Detect**, side by side: the secrets engine (known formats, secret rules, Shannon entropy), the pattern rules (YAML and regular expressions) and the Python taint analysis (the ast module); the structural app checks (manifest, network security config, Gradle, signing, Info.plist, pubspec); and the optional tools Bandit, Opengrep/Semgrep and Gitleaks. **3. Refine**: input tracing for Express, Next.js, Laravel, Android intents and Ktor, and the confidence of each rule from your reviews. **4. Merge** into one finding per weakness (noisy-OR) with its CWE, OWASP category and MASVS group; **5. ML**: a classifier (TF-IDF and logistic regression) gives a second opinion on each finding; **6. AI**: the optional review and deep scan. **7. Assess**: confirmed or probable, a risk from 0 to 10 per finding, a project score and a grade A-F; **8. Keys**: the inventory of keys and addresses, the danger of each key, and the live test when you ask for it. Use it to answer 'what happens, and in which order?'.

![3. Every stage of a scan](images/pipeline.png)

Arabic version: [images/pipeline.ar.png](images/pipeline.ar.png) · SVG: [images/pipeline.svg](images/pipeline.svg)

## 4. Taint analysis: following user input

A value that comes from outside (a **source**: req.query and req.body in Express, searchParams and context.query in Next.js, $request->input() and $_GET in Laravel and PHP, getStringExtra, intent.data and call.parameters in Android and Ktor) is marked as tainted. The mark **propagates** through assignments, string templates ("$x", `${x}`) and concatenation; in Python the AST engine also follows it across functions with function summaries. A **sanitizer** (intval, escapeshellarg, a parameterized query with ?, toIntOrNull ...) removes it; without one the value stays tainted. If a tainted value reaches a **sink** (an SQL query, a shell command, a file path, a redirect, HTML output, WebView.loadUrl), the finding is traced and can be confirmed: a vulnerability with evidence, not a guess.

![4. Taint analysis: following user input](images/taint.png)

Arabic version: [images/taint.ar.png](images/taint.ar.png) · SVG: [images/taint.svg](images/taint.svg)

## 5. How a finding is decided

This is how false alarms are kept down. A finding comes from one or more rules and engines. It is **confirmed** only with independent evidence: user input traced to the sink, or, for weaknesses that are the line itself (weak cryptography, a hard-coded key), two engines or one rule with high confidence; your review or a confident AI review also confirms it. Otherwise it is **probable**: a pattern without proof of a path, which strict mode moves to *Needs review* (out of the score). **Your review** then decides: *Real weakness* keeps it and raises the confidence of its rule, *False alarm* dismisses it in later scans too. The optional **AI review** answers true, false or uncertain, with a reason. Finally each open finding gets a risk from 0 to 10, and the project a score from 0 to 100 and a grade A-F.

![5. How a finding is decided](images/finding-status.png)

Arabic version: [images/finding-status.ar.png](images/finding-status.ar.png) · SVG: [images/finding-status.svg](images/finding-status.svg)

## 6. The learning loop

How a discovery becomes a permanent rule. Three inputs: the **AI deep scan or the AI auditor** finds what no rule reported, **your reviews** turn false alarms into exclusions, and **coverage gaps** (a language with no rule for a weakness) ask for a first rule. The model writes a **candidate rule** as JSON (pattern, examples, CWE, evidence line). Nine **automatic checks** test it: schema, compiles, fast (in a sandbox), specific, matches the evidence, passes its own examples, silent on clean code, small blast radius, novelty. A rule that fails gets the reasons back once for a correction and is then **rejected automatically**; a rule that passes **waits for you** in AI Lab → Learning (Approve / Reject). An **active rule** finds the weakness statically from the next scan, with no AI needed; it starts on probation with a modest confidence, and your later reviews raise it or quarantine it.

![6. The learning loop](images/learning-loop.png)

Arabic version: [images/learning-loop.ar.png](images/learning-loop.ar.png) · SVG: [images/learning-loop.svg](images/learning-loop.svg)

## 7. Where rules come from and how you control them

Three groups feed one rule set: **built-in** rules written with the tool (web, Android, Kotlin, Flutter, Laravel, Express, Next.js and the keys of AI providers), **imported** rules converted from Gitleaks, DevSkim, Betterleaks and CodeQL (with their licences and sources recorded), and **learned and your own** rules (AI rules you approved, and rules from the guided editor). Every rule is **vetted**: its vulnerable examples must match and its safe ones must not, slow patterns are refused, and the DevSkim and Gitleaks imports were also measured for false alarms on real projects. On the **Rules** page you switch rules on and off, edit them (a change to a shipped rule is kept in a separate small file, survives an update and can be undone) and write new ones, with the coloured pattern and its explanation, live tests and the regex help; the command line does the same. The **engines read them**: pattern rules for the languages they name, secret rules on every file.

![7. Where rules come from and how you control them](images/rules.png)

Arabic version: [images/rules.ar.png](images/rules.ar.png) · SVG: [images/rules.svg](images/rules.svg)

## 8. Keys: from a string in the app to a kept danger score

What happens to a key. It is **found** by the secrets engine and the key rules (among them the keys of AI providers such as Groq, OpenRouter, xAI, DeepSeek or Mistral) in source code, .env files, Android resources, DEX strings and the strings of compiled Dart code, and the key list shows it masked. It is **identified**: the provider comes from the format of the value (gsk_, sk-or-v1-, AIza ...) or, for keys without a prefix, from the name next to it. With your consent, **Test all keys** sends each key one read-only request to its provider's own HTTPS address (a model list, the account, the balance or the token status), follows no redirect and removes the key from everything it keeps: the key works, works with restrictions, or is rejected. A key that no request can test (a password, a private key, a webhook that would post a message) is **assessed** from what it is and where it is. Every key then gets a **danger** from 0 to 10, a level (critical, high, medium, low, info) and its kinds of **damage** (costs, data, changes, account, messages, money, code, infrastructure, identity, privacy, quota), from the severity, what the provider allows, where the key is (inside an app package anyone can extract, in source code, only in test code) and the test result. The results are **kept with the scan**: in the history, on the APIs & keys page and in the HTML, PDF and JSON reports.

![8. Keys: from a string in the app to a kept danger score](images/keys.png)

Arabic version: [images/keys.ar.png](images/keys.ar.png) · SVG: [images/keys.svg](images/keys.svg)
