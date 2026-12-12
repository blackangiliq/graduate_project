# Web interface (React)

The interface of the analyzer: React + TypeScript, built with Vite into `../sca/web/static`,
which the Python server (`python -m sca ui`) serves together with the JSON API described
in [`docs/WEB_API.md`](../docs/WEB_API.md). The built files are committed, so running the
analyzer needs Python only; Node.js is needed only to change the interface.

```
npm install          # once: react, react-dom, vite, @vitejs/plugin-react, typescript
npm run check        # type-check (tsc --noEmit)
npm run build        # writes ../sca/web/static (the folder is emptied first)
npm run dev          # http://localhost:5173 with the API proxied to a server started
                     # with: python -m sca ui --no-browser   (port 8765)
```

`src/react-shim.d.ts` declares the small part of React the code uses, so type-checking
works without `@types/react`.

## Layout

| File | What it holds |
| --- | --- |
| `src/App.tsx` | the shell: side navigation, language and theme switches, hash routes |
| `src/store.tsx` | language, theme, server meta, the open scan, toasts, `useLoad` |
| `src/api.ts` | requests with the server token, downloads, `followJob` (polls a background job) |
| `src/i18n.ts`, `src/i18n_ar.ts` | English in the code, Arabic keyed by the English text; RTL |
| `src/ui.tsx`, `src/icons.tsx`, `src/markdown.tsx` | shared components, inline icons, a safe Markdown renderer |
| `src/pages/ScanPage.tsx` | choose a folder or app file, automatic stack detection, scan settings, progress |
| `src/pages/ResultsPage.tsx` + `results/` | overview (with "Rules that found something", `Overview.tsx`), findings (list + detail + review; rule ids link to the rules), APIs & keys (`Inventory.tsx`: summary cards, warnings, "Test all N keys" with its consent dialog; `KeysTable.tsx`: key, service, detected by, where, danger, live test, and the detail of each key), app facts, files, runtime, reports |
| `src/pages/RulesPage.tsx` + `rules/` | the rule library and the guided rule editor: coloured pattern field with explanations, snippets, "build from an example", live tests, the regex help window |
| `src/pages/AiPage.tsx` | the AI auditor (tool calls shown step by step, permissions), the learning queue, the provider settings |
| `src/pages/HistoryPage.tsx`, `GuidePage.tsx` | saved scans with score trends; the documents |
| `src/pages/research/` | aggregate evaluation data, static maintainability summaries and the printable bilingual view |

## Project evaluation

Use `#/research` in the app or open the local file [Research.html](../docs/Research.html) in a browser.
The offline build starts in Arabic. It includes no saved scan, account information or live API calls.
The charts reflect archived experiment versions and the two source snapshots from build time.
See the [Arabic methodology](../docs/RESEARCH_AR.md) for scope, limitations and the demonstration.

From the repository root, refresh the aggregate inputs after changing the corresponding sources.
Run `npm --prefix web ci` once to install the pinned front-end dependencies. The tests
use Node.js type stripping and were verified with Node 22.22.2. For read-only checks run
`python -m tools.research_snapshot --check` and `node web/maintainability.mjs --check`.

```sh
python -m tools.research_snapshot
node web/maintainability.mjs --snapshot
python -m pytest -q tests/test_research.py
npm --prefix web run test:research
npm --prefix web run check
npm --prefix web run research:offline
npm --prefix web run build
```

## Address options

The page is chosen after `#/` (hash routes): `#/scan`, `#/results/<scan id>` with
`/overview`, `/findings`, `/apis`, `/app`, `/files`, `/runtime` or `/reports`,
`#/rules/<rule id>` and `#/rules/new`, `#/ai/auditor`, `#/ai/learning`, `#/ai/provider`,
`#/history`, `#/research`, `#/guide/<page>`. Three query parameters before the `#` set this visit:

| Parameter | Effect |
| --- | --- |
| `?lang=ar` (or `en`) | the language, without changing the saved choice (`src/store.tsx`) |
| `?theme=light` (or `dark`, `system`) | the theme, without changing the saved choice |
| `?target=<path>` | the path field of **New scan** (`ScanPage.tsx`) |

For example `http://127.0.0.1:8765/?lang=ar&theme=light#/results/h3/apis`.
`tools/ui_screenshots.py` uses them to take the screenshots of `docs/images` with a headless
Chrome or Edge.

Security: React escapes all text; the Markdown renderer builds elements (no raw HTML) and
allows only http(s) links and images from `/api/images/`; every API call carries the token
that the server writes into `index.html`.
