# Web interface: the JSON API

The web interface is a React application (`web/`, built into `sca/web/static/`) served by a
small Python server (`sca/web/`) that uses only the standard library. Start it with:

    python -m sca ui                 # http://127.0.0.1:8765, opens the browser
    python -m sca ui --port 9000 --no-browser
    python -m sca ui --classic       # the previous Streamlit dashboard (app.py, port 8501)

The server never runs the scanned code. It binds to 127.0.0.1 unless `--host` says
otherwise (Docker uses `--host 0.0.0.0 --port 8501` together with `SCA_HOSTED=1`).

Environment variables of the server: `SCA_HOSTED=1` (hosted mode, below), `SCA_SCAN_ROOT`
(hosted: the folder whose paths may be scanned), `SCA_PUBLIC_HOST` (extra Host names, see
Security), `SCA_WEB_STATIC` (another folder with the built front-end), `SCA_WEB_TOKEN`
(local mode only, at least 16 characters: a fixed token for front-end development with
`npm run dev`), `SCA_WEB_LOG=1` (log requests and server errors to stderr), and those of the
analyzer (`SCA_DATA_DIR`, `SCA_LEARNED_DIR`, `SCA_ENV_FILE`, `SCA_LLM_*`).

## Security

* Every `/api/` request must carry the header `X-SCA-Token: <token>`. The token is created
  when the server starts (`secrets.token_urlsafe(32)`) and is written into the served
  `index.html`: the front-end's `index.html` contains exactly
  `<meta name="sca-token" content="" />` in `<head>` and the server fills in the content
  at serve time (if the tag is missing it is inserted after `<head>`). Requests without the
  token, or with a wrong one, get `403`.
  Two endpoints need no token, because an `<img>` or a health probe cannot send it:
  `GET /api/images/<name>` and `GET /api/health`. They still pass the Host check.
* The `Host` header must name the server: `127.0.0.1:<port>`, `localhost:<port>`,
  `[::1]:<port>`, the `--host` address with the port, or an entry of `SCA_PUBLIC_HOST`
  (comma separated; `name:port` allows that exact value, a bare `name` allows the name on any
  port; the Docker image sets `localhost,127.0.0.1`). This stops DNS rebinding. If an
  `Origin` header is sent it must name one of these hosts too (`null` is refused).
* Responses carry `Content-Security-Policy: default-src 'self'; img-src 'self' data:;
  style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none';
  base-uri 'none'; form-action 'none'`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy` and
  `Cross-Origin-Resource-Policy: same-origin`; `/api/` and `index.html` also
  `Cache-Control: no-store` (files under `assets/` are cached, their names carry a hash).
* Request bodies need a `Content-Length` (chunked bodies get `411`). JSON bodies: at most
  4 MiB. Uploads: 200 MiB locally; hosted 50 MiB for one file and 128 MiB for a split set.
  Runtime capture imports: 64 MiB. A larger body gets `413` before it is read.
* Hosted mode (`SCA_HOSTED=1`) keeps the restrictions of the current dashboard: no paths
  from the client except inside `SCA_SCAN_ROOT`, no native dialogs, no rules, learning,
  history, reviews, AI, live key checks, live runtime capture or external tools (Bandit,
  Semgrep, Gitleaks, the ML classifier); scans are never saved, run in a temporary folder
  that is deleted afterwards, and their files are shown from the scan's snapshot only. Error
  messages hide exception details. Job, scan and upload ids are random (another user cannot
  guess them). `GET /api/meta` tells the client which features are on (`features`); a
  disabled endpoint answers `403`.
* Errors: `{"error": {"code": "not_found" | "bad_request" | "forbidden" | "conflict" |
  "failed" | "unavailable", "message": "..."}}` with the matching HTTP status (`400`,
  `403`, `404`, `405`, `409`, `411`, `413`, `500`, and `501` with `unavailable` when the AI
  auditor module is missing).

## Identifiers

* `sid` (scan id) is a string: `"h<id>"` for a scan saved in history, `"m<n>"` for a scan
  kept only in memory (not saved; random `"m<hex>"` in hosted mode). Results stay in memory
  for the life of the server (the last 20); a saved scan that is not in memory is loaded
  from history on first use. A memory scan that is saved later (a runtime capture saves it)
  is also reachable as `"h<id>"`.
* A finding is addressed by its index `n` in the scan's findings list (stable for the
  life of the scan) and carries its `fingerprint`.
* A key of the inventory is addressed by its id `"k1"`, `"k2"` ... (its position in the
  inventory of that scan).

## Meta

`GET /api/health` (no token) → `{"ok": true}`.

`GET /api/meta` →
```json
{"version": "1.5.0", "hosted": false,
 "features": {"rules": true, "learning": true, "history": true, "ai": true, "audit": true,
              "key_checks": true, "runtime": true, "runtime_import": true, "reviews": true,
              "native_dialogs": true, "server_paths": false, "uploads": true,
              "samples": true, "original_files": true},
 "capabilities": {"sklearn": true, "external": {"bandit": true, "semgrep": false,
                  "gitleaks": false}, "apk_tools": {"jadx": true, "apksigner": false}},
 "ai": {"configured": true, "label": "ollama/qwen2.5-coder:7b", "local": true,
        "preset": "ollama"},
 "rules": {"total": 632, "enabled": 605, "builtin": 267, "imported": 365, "learned": 0,
           "custom": 0, "pattern": 295, "secret": 337, "edited": 0, "exclusions": 0,
           "by_origin": {"builtin": {"total": 267, "enabled": 267}, "...": {}}},
 "facts": {"languages": 7, "extensions": 43, "rules": 605, "secrets": 348, "checks": 52,
           "engines": 7, "traced": 6},
 "languages": [{"id": "python", "name": "Python", "extensions": [".py"], "rules": 12,
                "depth": "ast" | "flutter" | "traced" | "rules"}],
 "apps": {"name": "Android apps", "extensions": [".apk", ".aab", "..."], "checks": 52},
 "samples": [{"id": "vulnerable", "name": "Vulnerable sample", "name_ar": "...",
              "path": "...", "kind": "folder" | "app"}],
 "labs": [{"id": "dvwa", "name": "DVWA", "path": "...", "present": true,
           "language": "PHP, JavaScript", "about": ["en", "ar"], "license": "GPL-3.0",
           "repo": "digininja/DVWA"}],
 "upload_suffixes": [".zip", ".apk", ".aab", ".apks", ".xapk", ".apkm"],
 "limits": {"json_bytes": 4194304, "upload_bytes": 209715200, "set_bytes": 209715200,
            "runtime_import_bytes": 67108864},
 "skip_intro": false,
 "storage": "C:/.../data/sca.db"}
```
The `rules` and `facts` numbers above are those of the shipped rules without local changes
(`rules` is `sca.rulebook.summary()`; `facts.rules` counts the enabled rules and
`facts.secrets` the enabled secret rules plus the 12 formats of the secrets engine); enabling,
disabling, learning or writing rules changes them.
`features.native_dialogs` is also false when tkinter is missing; `server_paths` is true only
in hosted mode with a readable `SCA_SCAN_ROOT`; `storage`, `samples` and `labs` are left out
(empty) in hosted mode.

`GET /api/scan-options` → the scan settings as the dashboard shows them (labels and help
from `sca.ui.texts.SETTINGS`): `[{"key": "use_bandit", "group": ["2. Static engines",
"..."], "label": ["en", "ar"], "help": ["en", "ar"], "default": true, "type": "bool" |
"int" | "text", "min": 5, "max": 200, "step": 5, "available": true, "note": ""}]`
(`min`/`max`/`step` for `int` only; `exclude_dirs` is `text` with a `placeholder`). The keys:
`use_rules use_ast use_secrets use_bandit use_semgrep use_gitleaks use_flutter
use_taint_lite apk_tools exclude_dirs use_ml use_llm deep llm_max deep_max_files
llm_timeout strict skip_tests use_feedback save_scan`. A tool that is not installed has
`available: false` and a `note`; in hosted mode the local-only settings are unavailable.
`use_llm` defaults to false (readiness needs a network call: ask `POST /api/ai/check`).
The AI provider, address, key and model are not scan options: scans use the AI settings of
the server (see AI).

`GET /api/i18n/ar` → `{"AR": {...}}`, the Arabic texts of the dashboard keyed by English.

`GET /api/guide` → `[{"id": "quick-start", "title": ["en", "ar"], "kind": "page"}, ...,
{"id": "doc-3", "title": ["en", "ar"], "kind": "document", "path": "docs/..."}]`. The pages
are `quick-start`, `settings`, `rules`, `flutter`, `diagrams`, `cli`, `references` (the
sub-tabs of the Guide tab, as Markdown with tables) and one `doc-<n>` per repository
document that exists.
`GET /api/guide/<id>?lang=en|ar` → `{"id": "...", "markdown": "..."}`. Images are written as
`![caption](/api/images/<name>)`.
`GET /api/images/<name>` (no token) → an image from `docs/images` only: the name must match
`^[A-Za-z0-9._-]+$` (no folders) and end in `.png .svg .jpg .jpeg .gif .webp`.

## Target

`POST /api/detect` `{"path": "C:/code/shop"}` →
```json
{"path": "C:/code/shop", "exists": true, "kind": "folder" | "app" | "file" | "missing",
 "note": "text of target_note()", "note_ar": "...",
 "stack": {"kind": "folder", "stacks": [{"id": "laravel", "name": "Laravel",
           "category": "web", "evidence": ["composer.json"]}],
           "languages": {"php": 120}, "manifests": ["composer.json"], "files": 900,
           "truncated": false},
 "split_apks": ["base.apk", "split_config.arm64_v8a.apk"],
 "adjacent_apks": ["base.apk", "..."], "adjacent_folder": "C:/apks",
 "split_error": "...",
 "previous": {"sid": "h12", "id": 12, "target": "...", "started_at": "...", "score": 40,
              "grade": "D"} }
```
`split_apks`: the folder is a flat set of APKs (scan the folder). `adjacent_apks` /
`adjacent_folder` (only for a `base.apk` with siblings): the dashboard's "Include adjacent
APK parts" choice; scan `adjacent_folder` to include them. `split_error` when the folder is
not a valid set. `previous` is the latest saved scan of exactly this path (local only).
Hosted: the path must be inside `SCA_SCAN_ROOT` (else `403`); `"upload:<id>"` describes an
upload.

`POST /api/browse` `{"kind": "folder" | "file"}` → `{"path": "..." | null}` (native
dialog in a separate process; local mode only).

`POST /api/upload?name=<file name>&set=<optional set id>` with the raw bytes as the body
(`Content-Type: application/octet-stream`) → `{"path": "...", "name": "...",
"size": 123, "set": "abc" | null, "files": ["base.apk", "..."]}`.
One file (no `set`): a `.zip` source archive or an app package (`.apk .aab .apks .xapk
.apkm`), checked to be a ZIP; locally it is stored once per content in
`<data>/uploads/<sha256>-<name>` and `path` is that file. Files uploaded with the same `set`
(letters, digits, `-`, `_`; or `set=new` to let the server choose, the id is returned) are
one split-APK set of `.apk` files; locally the returned `path` is the folder that holds
them (scan it after the last file). Hosted mode keeps uploads in memory only (at most 8,
for an hour) and `path` is an opaque `"upload:<id>"` reference to pass to `/api/scans`;
the upload is removed when it is scanned.

## Scans and jobs

`POST /api/scans` `{"target": "C:/code/shop", "options": {"use_bandit": true, ...},
"save": true, "lang": "en"}` → `{"job": "j7"}`.
Options are the keys of `/api/scan-options` (unknown keys and wrong types are rejected with
`400`; missing ones take their default; an unavailable option is off). `save` defaults to
the `save_scan` option. `lang` (`en`/`ar`) is the language of the explanations and
reports. A missing target, a path that does not exist and an app file that is not a ZIP are
rejected at once with `400`. Hosted: `target` is `"upload:<id>"` or a path inside
`SCA_SCAN_ROOT`.

`GET /api/jobs/<job>?after=<n>` →
```json
{"job": "j7", "kind": "scan" | "learn" | "bootstrap" | "audit" | "runtime" | "keys",
 "state": "running" | "done" | "failed" | "cancelled", "progress": 0.42,
 "message": "the text of the latest event", "cancel_requested": false,
 "events": [{"i": 12, "kind": "step" | "file" | "result" | "warn" | "tool" | "say",
             "text": "Pattern rules: file 3 of 7 - app.py",
             "text_ar": "...", "template": "%s: file %d of %d - %s",
             "args": ["Pattern rules", 3, 7, "app.py"], "data": {}}],
 "result": {"sid": "h13", "saved": true, "scan_id": 13}, "error": null}
```
Events with `i` greater than `after` only (`after` defaults to -1: all). The client polls
every 500 ms while `running`. Scan events are the pipeline's progress messages
(`sca.pipeline.Message`: `kind`, `template`, `args`, and the English `text`; `text_ar` is
the dashboard's Arabic rendering). A `file` event replaces the previous event when that was a
`file` event too, so only the latest file is kept; `step` and `result` events are all kept.
`template`/`args`/`text_ar` are present on scan events; other jobs send `text` and `data`.
`error` is a message for the user (hosted: no exception details).
`POST /api/jobs/<job>/cancel` → `{"ok": true, "state": "running"}`: the job stops at its next
progress report (between files or steps) and ends `cancelled`. At most 4 jobs run at once
(`409` otherwise); finished jobs are forgotten after a while (the last 60 are kept).

## Results

`GET /api/scans/<sid>?lang=` → the summary:
```json
{"sid": "h13", "scan_id": 13, "target": "...", "target_name": "shop", "started_at": "...",
 "duration_seconds": 12.3, "files_scanned": 40, "lines_scanned": 9000,
 "languages": {"php": 30}, "stack": {...}, "score": 35, "grade": "D",
 "counts": {"critical": 1, "high": 4, "medium": 6, "low": 2, "info": 0},
 "status": {"open": 13, "needs_review": 3, "likely_false_positive": 1, "dismissed": 0},
 "tiers": {"confirmed": 5, "probable": 8}, "total": 17, "open": 13,
 "owasp": [{"id": "A03", "name": "Injection", "full": "A03:2021 Injection", "count": 6}],
 "mobile": [{"id": "M5", "name": "Insecure Communication", "name_ar": "...", "count": 2}],
 "masvs": [{"id": "MASVS-NETWORK", "name": "Network Communication", "name_ar": "...",
            "count": 2}],
 "top_files": [{"file": "index.php", "count": 7, "worst": "critical"}],
 "rules_fired": [{"id": "PHP-SQLI-001", "title": "...", "count": 3, "open": 3,
                  "worst": "critical", "cwe": "CWE-89", "engines": ["rules"]}],
 "engines_used": ["rules", "secrets"], "engine_notes": {"rules": "..."},
 "ai": {"llm": "disabled"}, "steps": ["..."],
 "step_log": [{"kind": "step" | "result", "text": "...", "text_ar": "...",
               "template": "...", "args": [...]}],
 "is_app": false, "app_kind": "", "app_title": ["Android app: x", "..."] | null,
 "file_tab": "source" | "decoded", "has_app": false, "has_inventory": true,
 "has_previews": true, "saved": true, "strict": false, "lang": "en"}
```
`counts`, `owasp`, `mobile`, `masvs`, `top_files` and `tiers` count open findings only
(as the dashboard). `rules_fired` lists every rule that reported a finding of the scan (all
findings, open or not; each id of a merged finding's `rule_ids` counts): `count` findings,
`open` of them open, the `worst` severity, and the title, CWE and engines of its first
finding; sorted by worst severity, then count. The Overview's "Rules that found something"
card shows it. `steps` is empty for a scan loaded from history.

`GET /api/scans/<sid>/findings?lang=` → `{"findings": [Finding...], "total": 17}` where a
Finding is the `Finding.to_dict()` fields plus `n`, `kb_name` (CWE name, empty when it is
only the number), `focus` (the value to highlight on the line, e.g. the key the finding is
about, or ""), `location_kind` (`"source" | "decoded" | "recovered" | "decompiled" |
"strings" | "summary" | "placeholder" | "decoded_literal" | "unavailable"`) and
`previewable` (the line is in the scan's file snapshot).

`GET /api/scans/<sid>/findings/<n>?lang=` → the finding plus `cwe_info` (`name`, `owasp`,
`description`, `fix`, `references`, `owasp_mobile`, `owasp_mobile_name`, `masvs`,
`masvs_name`), `explanation` (`why`, `fix`, `finding_description`: the "Why it matters" /
"How to fix" texts of the Findings tab with its special cases), `text` (the explanation
`finding_text()` builds: ±3 numbered lines), `credential` (the credential kind, or ""),
`member` (the APK holding the file), and `code`: `{"file": "...", "start": 10,
"lines": ["..."], "highlight": [14, 14], "column": [5, 20] | null, "source": "original" |
"snapshot", "origin": "source", "window": {"first", "last", "total"}, "derivation": {...}}`
(±8 lines around the finding; context lines are cut at 1200 characters, the selected line is
a window around its focus; `window` only when that line was cut; `original` when the local
server read the unchanged file from disk, digest checked). `code` is `null` when the line is
outside the snapshot.

`POST /api/scans/<sid>/findings/<n>/review` `{"verdict": "tp" | "fp" | "clear"}` →
`{"finding": Finding, "score": 40, "grade": "D", "counts": {...}, "status": {...},
"tiers": {...}}` (`sca.review.review`: stored for later scans, applied now, key inventory
refreshed; local mode only).

`GET /api/scans/<sid>/app` → the app facts (`result.app`) shaped as sections:
`{"present": true, "title": ["Flutter app: com.x", "..."], "facts": {...raw result.app
without "apis"...}, "sections": [{"id": "identity", "title": ["en", "ar"], "rows":
[{"label": ["en", "ar"] | "text", "value": "...", "value_ar": "...", "level": "ok" | "warn"
| "bad" | "info"}]}]}`. Section ids: `identity` (package, version, SDKs and every single fact),
`members` (APK files of a set), `coverage`, `permissions`, `signing`, `components`,
`deep_links`, `packages` (Flutter), `endpoints` (only scans saved before the inventory
existed), `warnings`. A row label is a pair when the label is a known text, else the name
itself (a permission, a component, a package). `value_ar` only when the value is a known
word. `{"present": false, ...}` without app facts.

`GET /api/scans/<sid>/inventory` → the API and key inventory the dashboard's "APIs and keys"
panel uses (the full observed values of a fresh scan, `ScanResult.visible_apis`, else the
masked stored one): `{"present": true, "summary": {...}, "alerts": [{"level", "code", "args",
"text", "text_ar"}], "endpoints": [...], "hosts": [...], "calls": [...], "paths": [...],
"config": [...], "env": [...], "keys": [{"id": "k1", "ref": "3f9c0a7d5e21b864",
"kind": "Google API key", "type": "Google API key", "provider": "google" | "github" |
"gitlab" | "slack" | "openai" | "groq" | "..." | "", "service": "Google",
"masked": "AIza************Xy", "files": [...], "locations": [{"file": "...", "line": 3}],
"rules": ["SECRET-GOOGLE-001", "GITLEAKS-gcp-api-key"], "testable": true,
"live_testable": true, "tests": ["google", "firebase"] | ["token"] | [],
"assessment": {...}, "check": {...} | null, "severity": "high", "public": false,
"advice": "google" | "ai" | "...", "advice_text": "...", "advice_text_ar": "...",
"rule_id": "...", "cwe": "...", "count": 1, "dismissed": false,
"claims": {...}}], "firebase": {"project": {...firebase facts...}, "targets":
[{"kind": "rtdb", "target": "...", "path": "", "source": "...", "endpoint": "..."}]},
"warnings": ["..."], "values_visible": true, "key_values_masked": false, "key_checks": true,
"coverage": {...}, "truncated": {...}, "is_app": false}`.
In local mode, a key with retained original evidence has `value` (the complete original)
and `value_available: true`, alongside `masked`. Hosted views and legacy scans without
original evidence do not expose an original value. Local configuration, environment,
Firebase and address rows also show retained originals. The `secret` flag is a
classification, not a visibility setting. Live-check response evidence stays redacted;
requests refer to keys by `id`. `tests` names the checks that can test the key (`google`: `google_key_check`;
`firebase`: the key belongs to the Firebase project; `token`: `token_check`). The fields
of the key danger (`sca/keyrisk.py`):

* `ref`: a stable reference of the key (`keyrisk.key_ref`: a hash of its rule, type,
  service, first place and `value_sha256`), the same for the raw values of a fresh scan
  and the masked values of a saved one. Different values on the same line remain distinct.
  Older location-only references are accepted only when unambiguous; key test results are
  kept under the reference.
* `rules`: every rule that reported the key (the inventory's rule first, then the rules of
  the findings at its places; at most 12). The dashboard shows them as links to the rules
  (**Detected by**).
* `provider`: the checker of `tests`, else the provider `keyrisk.identify` found (from the
  value's format or the names next to it), else `""`.
* `testable`: the key has a value kept on the server and was not dismissed, so **Test all
  keys** gives it a result (a live test or an assessment). `live_testable`: a read-only
  request can test it (a `tests` checker or a provider with a live check).
* `assessment`: `keyrisk.assess()` with the kept test result: `{"danger": 8.0, "level":
  "critical" | "high" | "medium" | "low" | "info", "status": "valid" | "restricted" |
  "invalid" | "public_only" | "error" | "not_testable" | "untested", "provider": "groq", "provider_name":
  "Groq", "category": "ai" | "code" | "cloud" | "payment" | "messaging" | "email" |
  "maps" | "data" | "monitoring" | "google" | "private_key" | "password" | "jwt" |
  "crypto" | "signing" | "generic", "impact": ["en", "ar"], "damage": [["en", "ar"]],
  "damage_kinds": ["billing", "data"], "reasons": [["en", "ar"]], "testable": true,
  "no_check": ["en", "ar"], "docs": "https://..."}`. Levels: critical from 9, high from 7,
  medium from 4.5, low from 2, else info. `damage_kinds` are keys of `keyrisk.DAMAGE`
  (billing, data, write, account, messaging, money, code, infrastructure, identity,
  privacy, quota); `no_check` says why there is no live test (empty when there is one).
* `check`: the result of the last key test kept with the scan (an item of the key test
  result below, without `id`), or `null`.

The inventory also returns `resources`: the backend resources (Firebase) found in the scan,
one per target of `firebase.targets`, each with the danger of the access without signing in:
```json
"resources": [{"kind": "rtdb" | "storage_list" | "storage_metadata" | "firestore" |
               "firestore_collection", "target": "...", "path": "", "source": "...",
               "endpoint": "https://...", "resource": "Firebase Realtime Database",
               "testable": true, "assessment": {...}, "check": {...} | null}]
```
`resource` names the kind (Firebase Realtime Database, Firebase Storage bucket (listing),
Firebase Storage object, Cloud Firestore document, Cloud Firestore collection).
`assessment` is `keyrisk.assess_resource()` of the kept result (or "not tested"):
`{"danger": 6.0, "level": "medium", "status": "valid", "authenticated": false,
"provider": "firebase", "provider_name": "Firebase", "service_name": ["en", "ar"],
"category": "data", "impact": ["en", "ar"], "damage": [["en", "ar"]], "damage_kinds":
["data", "privacy"], "reasons": [["en", "ar"]], "testable": true, "no_check": ["", ""],
"docs": "https://firebase.google.com/docs/rules"}`. From the outcome of the anonymous
check (`sca/firebase_check.py`):

| Outcome | `status` | `level` (danger) | Meaning |
|---|---|---|---|
| `anonymous_operation_allowed` with no returned data | `valid` | info (1.0) | an empty response does not prove that a guessed resource exists |
| `anonymous_operation_allowed` with names/metadata only | `valid` | low (2.0) | child names or object metadata were returned, without record/file contents |
| `anonymous_operation_allowed` with bounded record content | `valid` | medium (5.0) | a sample was readable; sensitivity and intended audience need review |
| legacy `anonymous_operation_allowed` without count fields | `valid` | medium (6.0) | prior read/list evidence retains its earlier estimate |
| `anonymous_content_read_confirmed` | `valid` | high (8.0) | a bounded content sample was returned for the exact known object; sensitivity and intended public access still need review |
| `anonymous_operation_denied`, `anonymous_content_read_denied` | `invalid` | low (3.0) | this anonymous operation was refused; other paths, signed-in permissions and writes remain untested |
| `not_found_or_unavailable`, `billing_blocked_inconclusive`, `inconclusive`, `see_per_object_results` | `error` | info (1.0) | no conclusion |
| not tested yet | `not_testable` | info (1.0) | |

`authenticated` is `false` when the anonymous request was allowed, `true` when it was
refused, and `null` when untested or inconclusive (including not found or unavailable).
This describes the observed anonymous operation, not a global authentication guarantee.
`check` is the result kept with the scan (an item of `resources` in the key test result
below), or `null`.
`GET /api/scans/<sid>/inventory/download` → the same JSON as an attachment
(`api-inventory.json`).

Note: local file previews (`/files/content`, a finding's `text`, `code` and `focus`) and
the local key table show retained original credential values. Live-check evidence replaces
credential values by masked forms.

`GET /api/scans/<sid>/files` → `{"files": [{"path": "...", "language": "...", "lines": 120,
"available": 120, "origin": "source", "findings": 3, "member": "", "original": true,
"derivation": {...}}], "previews": true, "partial": false, "original_files": true}`
(`lines`: lines of the scanned file; `available`: lines kept in the snapshot; `partial`:
some file exceeds the preview budget).
`GET /api/scans/<sid>/files/content?path=&start=1&end=400` → `{"path": "...",
"start": 1, "end": 400, "lines": ["..."], "total": 900, "available": 900,
"language": "php", "origin": "source", "source": "original" | "snapshot",
"long_lines": [{"line": 7, "length": 90000}], "member": "", "derivation": null}`
(at most 2000 lines per request; a line longer than 8192 characters is cut and listed in
`long_lines`). With `&download=1` it returns the whole file as an attachment
(`text/plain`, `Content-Disposition` with the file name) instead of the JSON page;
`GET /api/scans/<sid>/files/download?path=` does the same. A path that is not in the scan
gives `404`.

`GET /api/scans/<sid>/report/<html|json|sarif|pdf>` → the report file
(`Content-Disposition: attachment`, `sca-report.<ext>`), made from `view_result()` as the
Reports tab does. PDF failures → `{"error": ...}` with `code: "failed"` (status 500).

## Key tests (one button per scan)

Local mode only (in hosted mode the server would contact services for anyone who can reach
it). Every request must say `"authorized": true` (the user confirmed that they own the keys
or resources or are authorized to test them); otherwise `400`.

`POST /api/scans/<sid>/keys/test` `{"authorized": true, "keys": ["k1", "k2"] | null,
"google_services": [...] | null, "firebase": true, "read_content": false,
"page_limit": 1, "object_limit": 1}` → `{"job": "j9", "keys": ["k1", "k2"],
"firebase": 2}`. Without `keys` the job gives a result to EVERY key of the inventory that the
reviewer has not dismissed (a live test or an assessment), and (unless `"firebase": false`)
checks the first 10 discovered Firebase resources; with `keys` it tests those keys (and
Firebase only with `"firebase": true`). For each key (`api_keys.check_one`) the provider is
found with `keyrisk.identify` (the value's format, or the rule, type, service and advice
next to it), then:

* Google keys go to `google_key_check.check_google_services` (all `SERVICES`, or
  `google_services`; Gemini keys included), GitHub/GitLab/Slack tokens to
  `token_check.check_token`;
* an AWS access key is checked with `keyrisk.aws_check` (a SigV4-signed STS
  `GetCallerIdentity`) when a secret access key is found next to it, else it is assessed;
* a key of another provider with a live check goes to `keyrisk.live_check`: one read-only
  request to the provider's own HTTPS address (a model list, the account, the balance or
  the token status, among them OpenAI, Anthropic, Groq, xAI, OpenRouter,
  DeepSeek, Mistral, Cohere, Hugging Face, Replicate, Together AI, Fireworks, ElevenLabs,
  LangSmith, Pinecone, npm, DigitalOcean, Cloudflare, Postman, Notion, Airtable, Heroku,
  Stripe, Square, Telegram, Discord, SendGrid, Mailgun and Mapbox). Requests never follow a
  redirect, time out after 15 s, send the key the way the provider expects, and the key is
  removed from the evidence (`[key]`);
* any other key (a password, a private key, a webhook, whose test would post a message, a
  Twilio or PayPal key without its pair, a Supabase key, an FCM legacy key, a provider
  without a free read-only request, an unknown service, a dismissed key, or a key of which
  only the masked value was kept) is `not_testable`: it is assessed from what and where it
  is, and `summary` says why it was not tested.

Each completed key is saved immediately. While the job runs, `result` contains the
completed `keys`, `resources`, `firebase`, `counts`, `saved`, and `partial:true`; completion
sets `partial:false`. A later error or cancellation retains already completed results.
The inventory's `active_key_jobs` allows the UI to reconnect after navigation or reload.
Per-key operations appear inline in the same key list, without requiring a details dialog
or waiting for the entire batch to finish.

Firebase resources (the Realtime Database, a Storage bucket or object, a Firestore document
or collection) go to `firebase_check` with an anonymous, read-only request: GET only, no
sign-in; nothing is written, enumerated beyond the page budget, or deleted
(`check_storage_pages` with `page_limit` pages for a bucket listing,
`check_discovered_contents` with `object_limit` one-byte reads when `read_content`,
`check_firebase` for the rest; budgets 1-20). Each resource gets `keyrisk.assess_resource()`:
an allowed read/list operation → `valid`, with risk based on actual returned data; an
explicitly requested file-content sample → `valid`, high; a refused anonymous operation → `invalid`, low; and unknown access
→ `error`, info, with `authenticated: null` (table above). None establishes all paths or
write permissions. The job's events say which key or resource is tested, its status and its
danger; its `result` is
```json
{"keys": [{"ref": "3f9c0a7d5e21b864", "id": "k1", "masked": "gsk_************g5",
           "provider": "groq", "provider_name": "Groq", "kind": "...", "service": "...",
           "status": "valid" | "restricted" | "invalid" | "public_only" | "error" | "not_testable",
           "summary": "Works: Groq accepted the key (lists what the key can see).",
           "checked_at": "2026-11-29T03:30:00+00:00", "live": true,
           "details": {...the evidence, without the key...},
           "assessment": {...as in the inventory...}}],
 "resources": [{"ref": "a1b2c3d4e5f60718", "kind": "firebase", "service": "Firebase",
                "provider": "firebase", "resource": "Firebase Realtime Database",
                "endpoint": "https://....firebaseio.com/.json", "status": "valid" |
                "invalid" | "error", "authenticated": false | true | null,
                "checked_at": "...", "live": true,
                "details": {...the full evidence of the anonymous check...},
                "assessment": {...as in the inventory's resources...}}],
 "firebase": [...evidence of each check...], "services": [...], "saved": true,
 "note": "Every result is a read-only check of exactly the operation shown, at this time, from this network. Nothing was modified or deleted; ..."}
```
`live` indicates that at least one request was attempted. `valid` means the named
operation accepted the credential; it does not establish every permission or unrestricted
access. `restricted` means the request was denied, without proving that the key is valid.
`public_only` means only expected public configuration was returned, not private data.
`invalid` requires credential-rejection evidence; `error` is inconclusive (for example,
rate limits, unreadable responses or transport errors). Google results retain the specific
denial reason (invalid key, application restriction, disabled service, billing or quota).
The results of the keys and
of the resources are kept with the scan (`ScanResult.key_checks`, keyed by `ref`
(`keyrisk.resource_ref` for a resource: a hash of its kind and address), without `id`)
and, for a saved scan, written back to the history (`Storage.update_scan`); `saved` says
whether that worked. The inventory returns them as `check` of each key and resource, so they
are shown again after a reload, and the reports include them: the HTML and PDF reports get
the columns Danger, Damage and Live test in the key table, and the JSON report has
`key_checks` (keys and resources).

Each kept check also exposes `probes`: one row per HTTP operation with `service`,
`operation`, `endpoint`, `attempted`, `outcome`, optional `http_status`, `reason` and
`interpretation`. Outcomes are `succeeded`, `denied`, `invalid`, `inconclusive` and
`not_tested`. `counts` on each check and `check_summary` on the inventory/job result contain
those five counts plus `attempted`. Unsupported or deliberately skipped keys count as
`not_tested`, never as successful requests. Network failures count as attempted but
inconclusive. Totals describe the latest retained checks per key/resource, not all historical
runs; nested pagination wrappers are not extra requests. Older retained evidence is normalized
to the same shape. HTML, PDF and JSON exports include the operation results and counts.

The single checks of the dashboard, synchronous:
* `POST /api/scans/<sid>/keys/google` `{"key_id": "k1" | null, "key": "..." | null,
  "services": [...], "authorized": true}` → `{"key_id", "masked", "status", "summary",
  "bound", "result"}` (`key` is a value the user typed; `bound`: the evidence's
  `key_sha256` matches the tested key).
* `POST /api/scans/<sid>/keys/token` `{"key_id": "k2" | null, "token": "..." | null,
  "authorized": true}` → `{"key_id", "masked", "provider", "service", "endpoint", "status",
  "summary", "bound", "result"}`; a value no checker recognises gets `400` ("Not tested").
* `POST /api/scans/<sid>/keys/firebase` `{"target": {"kind": "rtdb" | "storage_list" |
  "storage_metadata" | "firestore" | "firestore_collection", "target": "...", "path": ""}
  | "targets": [{...} | <index into inventory.firebase.targets>, ...] | neither (the
  discovered ones), "read_content": false, "page_limit": 3, "object_limit": 5,
  "authorized": true}` → `{"results": [...], "targets": [...]}` (at most 11 resources). The
  **Check** button of a row of the dashboard's "Backend access without signing in
  (Firebase)" table sends that one target with `"read_content": false`.

`GET /api/key-check/services` → `{"google": [{"id": "geocoding", "name": "...",
"endpoint": "..."}], "providers": [{"id": "github", "name": "GitHub", "endpoint": "...",
"method": "GET", "documentation": "..."}], "firebase": ["rtdb", "..."]}`.

## Anonymous API and database read checks

These routes are local-only. They operate on the saved scan inventory and use anonymous
GET requests, without replaying cookies or embedded URL credentials. The target plan
distinguishes observed addresses, derived bases/paths, and guessed common Firebase paths.
Every exclusion and budget limit remains visible. A successful empty response does not
prove a guessed Firebase collection exists, and readable JSON does not establish that
the data was intended to be private.

* `GET /api/scans/<sid>/endpoints?enumerate_paths=1&max_targets=40` returns
  `{targets, results, summary, budgets, dictionary, coverage, notes, active_jobs}`.
* `POST /api/scans/<sid>/endpoints/test` starts one sequential job. Body:
  `{"authorized":true,"enumerate_paths":true,"read_content":true,"include_keys":false,
  "row_limit":10,"byte_limit":32768,"max_targets":40}`.
* `POST /api/endpoints/test-history` accepts the same options and checks the newest saved
  scan of each application sequentially. `include_keys` defaults to `true` here. It
  returns `{job, apps, targets, budgets}`; poll/cancel through the existing job routes.

The job exposes partial per-app `summary` and `key_summary` while running. Completed
endpoint results are saved incrementally as `ScanResult.endpoint_checks`, independently
of credential-test counts. Cancellation keeps completed observations. The UI reconnects
to active jobs and shows saved responses after reload.

Saved check maps are merged in one database transaction. A stale loaded scan cannot
discard newer key or endpoint observations from another writer; the newest `checked_at`
entry wins for the same identity. Other explicitly edited scan fields keep their usual
update behavior.

`resume:true` on the history POST reuses completed saved checks with matching probe
options and runs the remaining work. Ordinary reruns use `resume:false`. Resume results
separate `reused_endpoints` and `reused_keys` from `requests_this_run` and
`new_key_summary`; the ordinary summaries include the retained and new observations.

An endpoint result contains `id`, `url`, `method`, `kind`, `provenance`, `source`, `status`,
`risk: {level, score, reason}`, `http_status`, `attempted`, `http_requests`, `record_count`,
`bytes_read`, `truncated`, `response_text`, `content_type`, `checked_at`, `scope` and `reason`.
Provider-specific results may include `request_url`, `child_keys_returned`,
`objects_returned`, `content_read`, `limit_reached` and `details`. A soft-404 control is
retained as `baseline`; its request is included in `http_requests`. The UI and HTML report
render response bodies as escaped text, never as executable HTML.

Statuses are `reachable_json`, `public_metadata`, `auth_required`, `empty`, `missing`,
`inconclusive` and `skipped`. Summary fields are `planned`, `attempted`, `http_requests`,
`succeeded`, `auth_required`, `empty`, `missing`, `inconclusive` and `skipped`. `succeeded`
counts responses containing data or metadata, not confirmed vulnerabilities. Counts refer
to the latest observation of each target, not cumulative historical traffic.
`http_requests` counts request attempts, including DNS/TLS/network failures and controls;
it does not claim that every attempted request reached the remote server.

The default body limit is 32 KiB. Firebase content reads request at most 10 immediate RTDB
children or Firestore documents; these are returned records, not recursive row counts or
database totals. Shallow child names and Storage metadata have separate counts. Generic
APIs may ignore pagination, so their body is bounded by bytes instead. The target limit
is configurable up to 200 per application; all targets omitted by a limit are shown.
No writes, recursive crawling, arbitrary redirect following, or private/metadata-network
targets are included in automatic probes. Unresolved runtime paths remain untested.

## Runtime analysis

* `GET /api/runtime/environment?refresh=1` → `sca.dynamic.environment.environment()`
  (cached 5 s; hosted: a fixed `{"available": false, "reasons": [...]}`).
* `POST /api/scans/<sid>/runtime/capture` `{"serial": "emulator-5554", "duration": 60,
  "mode": "spawn" | "attach", "native_hooks": true}` → `{"job": "j4"}` (local only; the
  package is the scan's; the scan is saved first if it was not; result `{"capture_id",
  "sid", "status", "session"}`).
* `POST /api/scans/<sid>/runtime/import` (raw capture JSON as the body, at most 64 MiB) →
  `{"session": {...validated capture, with capture_id...}, "sid": "h13"}`. The package must
  match the scan. Locally it is archived with the scan (saved first if needed); hosted it is
  kept in memory with the scan (`capture_id` `"r<hex>"`).
* `GET /api/scans/<sid>/runtime/sessions` → `{"sessions": [{"capture_id", "scan_id",
  "session_id", "package", "serial", "started_at", "status", "event_count",
  "observation_count"}]}`.
* `GET /api/runtime/sessions/<capture_id>?sid=h13` → the whole capture (`sid` is required
  in hosted mode and checks the binding locally).
* `POST /api/runtime/restart-observer` `{"serial": "..."}` → `restart_lab_observer()`
  (local only).

## History

Local mode only.
`GET /api/history?search=&offset=0&limit=25` → `{"total": 40, "items": [{"sid": "h13",
"id": 13, "target": "...", "started_at": "...", "duration_seconds": 3.2, "score": 35,
"grade": "D", "counts": {...}, "files": 40, "lines": 9000}], "offset": 0, "limit": 25,
"storage": "..."}`; `DELETE /api/history/<id>` (also `h<id>`) → `{"ok": true,
"deleted": 13}` (deletes its runtime sessions and evidence too; a missing id is not an
error); `GET /api/history/scores?target=...` → `{"points": [{"started_at": "...",
"score": 35}]}`.

## Rules

Local mode only.

`GET /api/rules/meta` → `{"languages": [...rulebook.LANGUAGES], "severities": [...],
"origins": ["builtin", "imported", "learned", "custom"], "origin_labels": {"builtin":
["Built in", "..."]}, "cwes": [{"id": "CWE-89", "name": "...", "owasp": "..."}],
"file_types": {"java": [".java", ...]}, "template": "...yaml...", "fields": [{"key":
"pattern", "label": ["en", "ar"], "help": ["en", "ar"]}], "summary": {...rulebook.summary},
"editable": [...]}`.

`GET /api/rules?origin=&language=&cwe=&state=enabled|disabled|edited&q=&kind=pattern|secret`
→ `{"rules": [{"id", "title", "languages", "cwe", "severity", "confidence", "origin",
"enabled", "edited", "kind", "file", "file_types", "source"}], "total": 666,
"summary": {...}}`.
`GET /api/rules/<id>` → every field of `Rule.as_dict()` (`pattern`, `exclude`,
`ignore_case`, `near`, `within`, `requires_taint`, `code_only`, `files`, `message`, `fix`,
`examples_vulnerable`, `examples_safe`, `note`, `source`, `license`, `url`,
`extra_excludes` ...) plus `file` (where it is defined), `file_types`, `shipped` (the
shipped raw values of an edited shipped rule, else null) and `stats` (`tp`, `fp`,
`adjusted_confidence`, `quarantined`, or null).
`POST /api/rules` (create, body = rule fields, or `{"rule": {...}}`; example lists may be
text with one line each) → the rule plus `warnings`; `PUT /api/rules/<id>` (the fields to
change; `enabled` is accepted too) → the rule plus `warnings`; `DELETE /api/rules/<id>`
(custom and learned rules; a shipped rule gets `400`, disable it) → `{"ok": true}`;
`POST /api/rules/<id>/reset` → `{"reset": true, "rule": {...}}`;
`POST /api/rules/state` `{"ids": [...], "enabled": true}` → `{"changed": 3}`.
`POST /api/rules/check` `{"rule": {...}, "replacing": "<id being edited>"}` →
`{"passed": true, "errors": [...], "warnings": [...], "checks": [{"name": "...",
"passed": true, "detail": "..."}]}` (`rulebook.check`; `checks` lists the errors as failed
checks and the warnings as passed ones).
`POST /api/rules/try` `{"pattern": "...", "exclude": "", "ignore_case": false,
"code": "..."}` → `{"lines": [2, 5], "error": "", "ok": true, "total": 9}` (sandboxed,
`rulebook.try_rule`; an empty pattern or code gets `400`).
`POST /api/rules/try-project` `{"rule": {...}, "sid": "h13"}` → `{"matches": [{"file",
"line", "text"}], "count": 3, "error": "", "lines_checked": 5000, "truncated": false}` (the
draft rule on the lines of the scan's file snapshot that the rule would read, in the
sandbox, at most 200 matches shown).
`GET /api/rules/export?origin=custom|learned|all&ids=a,b` → YAML text as an attachment;
`POST /api/rules/import` `{"yaml": "..."}` → `{"added": [...], "problems": [...]}`;
`POST /api/rules/<id>/exclusions/remove` `{"pattern": "..."}` → `{"removed": true}`.

## Learning

Local mode only. The learning jobs use the server's AI settings.

`GET /api/learning` → `{"pending": [...candidates], "rejected": [...last 15 rejected
automatically], "learned": [...], "coverage": {"python": {"CWE-89": 3}},
"gaps": {"kotlin": ["CWE-918"]}, "stats": [{"rule", "tp", "fp", "confidence", "adjusted",
"quarantined"}], "quarantined": ["RULE-ID"], "feedback": [...reviews],
"metrics": {"active_rules", "learned", "pending", "reviews", "quarantined"}}`.
`POST /api/learning/from-scan` `{"sid": "h13"}` → job (reads the project again);
`POST /api/learning/bootstrap` `{"languages": ["kotlin"] | "all", "cwes": [...] | null}` →
job; `POST /api/learning/from-feedback` → job. Their result: `{"created": 3, "pending": 2,
"rejected": 1, "candidates": [{"id", "status", "kind", "title"}]}`.
`POST /api/learning/<id>/approve` → `{"ok": true, "id", "status": "approved"}` (`400` when
it did not pass validation), `POST /api/learning/<id>/reject`,
`DELETE /api/learning/learned/<id>`; an unknown id gets `404`.

## AI

Local mode only.

`GET /api/ai/config?check=0|1` → `{"presets": {...PRESETS...}, "config": {"preset":
"ollama", "base_url": "...", "model": "...", "has_key": false, "key_env": "",
"custom_base_url": false, "session_only": false}, "status": {"ok": true, "message": "..."},
"local": true, "host": "localhost", "label": "ollama/...", "env_file": "..."}` (the API key
itself is never returned; `status` is the provider check, cached 30 s; `check=0` skips it
and gives `ok: null`).
`PUT /api/ai/config` `{"preset", "base_url", "model", "api_key" (optional: the current key
is kept, or the preset's environment variable is used), "save": true}` → the same view plus
`saved_to`. `save: true` writes the `.env` file (`save_config`); `save: false` keeps the
settings for this server session only. Scans, learning and the auditor use these settings.
`GET /api/ai/models?preset=&base_url=` → `{"models": [...], "local": true}`;
`POST /api/ai/check` (optional body with `preset`, `base_url`, `model`, `api_key` to test
before saving) → `{"ok": false, "message": "..."}` (not cached).

### The AI auditor

`POST /api/ai/audit` `{"sid": "h13", "message": "Review the critical findings",
"session": null | "a3", "permissions": {"verdicts": false, "findings": false,
"activate_rules": false}, "max_steps": 12, "lang": "en" | "ar"}` →
`{"job": "j11", "session": "a3"}`. Without `session` a new session is made for `sid`
(`sca.ai.agent.AuditSession(client, result, files, storage, permissions, lang)`, with the
scan's source files read again once and cached); with `session` the conversation goes on
(`sid` is then taken from the session; new `permissions` and `lang` replace the old ones).
The job runs `AuditSession.run()`; each step is an event with
`kind: "tool"` (`data`: `{"tool": "search_code", "args": {...}, "result": {...short...},
"ok": true, "step": 2}`) or `kind: "say"` (`data`: `{"text": "...", "final": true}`). Its
`result` is `{"session": "a3", "sid": "h13", "answer": "...", "changes": {"verdicts":
[...], "findings": [...], "candidates": [...], "activated": [...]}}`. A session that is
still answering gets `409`; `501` with code `unavailable` when `sca/ai/agent.py` is
missing.
`GET /api/ai/audit/<session>` → `{"session": "a3", "sid": "h13", "busy": false,
"transcript": [...]}`.
