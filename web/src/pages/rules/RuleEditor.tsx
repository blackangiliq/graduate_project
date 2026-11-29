// A guided editor for one rule: what to find, the pattern, examples tested live,
// the text the user reads, then the full check and save.
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api";
import { Icon } from "../../icons";
import { LANGUAGE_NAMES, pick, SEVERITY_LABEL, t } from "../../i18n";
import { useApp } from "../../store";
import type { CheckReport, Rule, RulesMeta, Severity } from "../../types";
import { SEVERITIES } from "../../types";
import { Badge, Button, Confirm, ErrorBox, Field, Notice, Spinner, Switch, useDebounced } from "../../ui";
import { ExampleBuilder, PatternInput, RegexHelp } from "./PatternTools";
import { toJs, type Recipe } from "./regex";

export type Draft = Partial<Rule> & { id?: string };

const EMPTY: Draft = {
  id: "", title: "", languages: [], cwe: "", severity: "medium", confidence: 0.6, pattern: "",
  exclude: "", ignore_case: false, code_only: false, files: [], message: "", fix: "",
  examples_vulnerable: [], examples_safe: [], enabled: true,
};

function lines(list?: string[]): string {
  return (list || []).join("\n");
}

function split(text: string): string[] {
  return text.split("\n").map((s) => s.replace(/\s+$/, "")).filter((s) => s.trim());
}

function suggestId(draft: Draft): string {
  const language = (draft.languages?.[0] || "any").toUpperCase().slice(0, 4);
  const cwe = (draft.cwe || "").replace(/\D/g, "") || "000";
  return `MY-${language}-${cwe}-${Math.random().toString(36).slice(2, 5).toUpperCase()}`;
}

function Highlight({ text, pattern, ignoreCase }: { text: string; pattern: string; ignoreCase: boolean }) {
  const re = pattern ? toJs(pattern, ignoreCase) : null;
  if (!re) return <>{text}</>;
  const parts: (string | JSX.Element)[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = re.exec(text)) && guard++ < 20) {
    if (m[0] === "") { re.lastIndex++; continue; }
    parts.push(text.slice(last, m.index));
    parts.push(<mark key={m.index} style={{ background: "#f2c94c88", borderRadius: 3 }}>{m[0]}</mark>);
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return <>{parts}</>;
}

function ExampleResults({ list, matched, expect, pattern, ignoreCase }: {
  list: string[]; matched: number[] | null; expect: boolean; pattern: string; ignoreCase: boolean;
}) {
  if (!list.length) return null;
  return (
    <div className="examples col" style={{ gap: 3, marginTop: 6 }}>
      {list.map((line, index) => {
        const hit = matched ? matched.includes(index + 1) : null;
        const good = hit === null ? null : hit === expect;
        return (
          <div key={index} className={`ex ${good === null ? "" : good ? "good" : "bad"}`}>
            <span className="mark" style={{ color: good === null ? "var(--text-3)" : good ? "var(--ok)" : "var(--bad)" }}>{good === null ? "…" : good ? "✓" : "✗"}</span>
            <span className="grow break"><Highlight text={line} pattern={pattern} ignoreCase={ignoreCase} /></span>
            {good === false && <span className="tiny" style={{ fontFamily: "var(--font)" }}>{expect ? t("not found") : t("matched by mistake")}</span>}
          </div>
        );
      })}
    </div>
  );
}

export function RuleEditor({ rule, meta, isNew, onSaved, onDeleted, sid }: {
  rule: Draft | null; meta: RulesMeta; isNew: boolean; onSaved: (rule: Rule) => void; onDeleted: (id: string) => void; sid?: string;
}) {
  const { toast } = useApp();
  const [draft, setDraft] = useState<Draft>(() => ({ ...EMPTY, ...(rule || {}) }));
  const [vulnerable, setVulnerable] = useState(lines(rule?.examples_vulnerable));
  const [safe, setSafe] = useState(lines(rule?.examples_safe));
  const [own, setOwn] = useState("");
  const [help, setHelp] = useState(false);
  const [builder, setBuilder] = useState(false);
  const [matches, setMatches] = useState<{ v: number[] | null; s: number[] | null; o: number[] | null; error: string }>({ v: null, s: null, o: null, error: "" });
  const [testing, setTesting] = useState(false);
  const [report, setReport] = useState<CheckReport | null>(null);
  const [checking, setChecking] = useState(false);
  const [saving, setSaving] = useState(false);
  const [project, setProject] = useState<{ matches: { file: string; line: number; text: string }[]; count: number; error: string } | null>(null);
  const [projectBusy, setProjectBusy] = useState(false);
  const [askDelete, setAskDelete] = useState(false);
  const [cweText, setCweText] = useState(rule?.cwe || "");

  useEffect(() => {
    setDraft({ ...EMPTY, ...(rule || {}) });
    setVulnerable(lines(rule?.examples_vulnerable));
    setSafe(lines(rule?.examples_safe));
    setCweText(rule?.cwe || "");
    setReport(null);
    setProject(null);
  }, [rule]);

  const set = (patch: Draft) => { setDraft((d) => ({ ...d, ...patch })); setReport(null); };
  const shipped = draft.origin === "builtin" || draft.origin === "imported";
  const vList = useMemo(() => split(vulnerable), [vulnerable]);
  const sList = useMemo(() => split(safe), [safe]);
  const oList = useMemo(() => split(own), [own]);
  const probe = useDebounced(JSON.stringify([draft.pattern, draft.exclude, draft.ignore_case, vList, sList, oList]), 450);

  useEffect(() => {
    if (!draft.pattern) { setMatches({ v: null, s: null, o: null, error: "" }); return; }
    let alive = true;
    setTesting(true);
    const run = (list: string[]) => list.length
      ? api.post<{ lines: number[] | null; error: string }>("/api/rules/try", { pattern: draft.pattern, exclude: draft.exclude || "", ignore_case: !!draft.ignore_case, code: list.join("\n") })
      : Promise.resolve({ lines: [] as number[], error: "" });
    Promise.all([run(vList), run(sList), run(oList)])
      .then(([v, s, o]) => { if (alive) setMatches({ v: v.lines, s: s.lines, o: o.lines, error: v.error || s.error || o.error || "" }); })
      .catch((e: Error) => { if (alive) setMatches({ v: null, s: null, o: null, error: e.message }); })
      .finally(() => { if (alive) setTesting(false); });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [probe]);

  function body(): Draft {
    const full: Draft = {
      ...draft,
      id: draft.id || suggestId(draft),
      cwe: cweText.trim().toUpperCase().replace(/^(\d+)$/, "CWE-$1"),
      examples_vulnerable: vList,
      examples_safe: sList,
    };
    // only the fields a rule file holds (not origin, file, stats ... of the listing)
    const keep = new Set([...(meta.editable || []), "id", "kind", "enabled"]);
    if (!meta.editable?.length) return full;
    return Object.fromEntries(Object.entries(full).filter(([key]) => keep.has(key))) as Draft;
  }

  async function check() {
    setChecking(true);
    try {
      setReport(await api.post<CheckReport>("/api/rules/check", { rule: body(), replacing: isNew ? undefined : draft.id }));
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setChecking(false);
    }
  }

  async function save() {
    setSaving(true);
    try {
      const data = body();
      const saved = isNew ? await api.post<Rule>("/api/rules", data) : await api.put<Rule>(`/api/rules/${encodeURIComponent(draft.id!)}`, data);
      toast(isNew ? t("The rule was created. It is used from the next scan.") : t("The rule was saved."), "ok");
      const warnings = (saved as Rule & { warnings?: string[] }).warnings || [];
      if (warnings.length) toast(warnings.join(" · "), "info");
      onSaved(saved);
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setSaving(false);
    }
  }

  async function tryProject() {
    if (!sid) return;
    setProjectBusy(true);
    try {
      setProject(await api.post("/api/rules/try-project", { rule: body(), sid }));
    } catch (error) {
      setProject({ matches: [], count: 0, error: (error as Error).message });
    } finally {
      setProjectBusy(false);
    }
  }

  async function action(kind: "reset" | "delete" | "toggle") {
    try {
      if (kind === "reset") {
        const fresh = (await api.post<{ rule: Rule }>(`/api/rules/${encodeURIComponent(draft.id!)}/reset`)).rule;
        toast(t("Your changes to this rule were undone."), "ok");
        onSaved(fresh);
      } else if (kind === "delete") {
        await api.del(`/api/rules/${encodeURIComponent(draft.id!)}`);
        toast(t("The rule was deleted."), "ok");
        onDeleted(draft.id!);
      } else {
        await api.post("/api/rules/state", { ids: [draft.id], enabled: !draft.enabled });
        const fresh = await api.get<Rule>(`/api/rules/${encodeURIComponent(draft.id!)}`);
        onSaved(fresh);
      }
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  function useRecipe(recipe: Recipe) {
    set({ pattern: recipe.pattern, title: draft.title || pick(recipe.title), cwe: recipe.cwe || draft.cwe, languages: draft.languages?.length ? draft.languages : recipe.languages });
    if (recipe.cwe && !cweText) setCweText(recipe.cwe);
    if (recipe.vulnerable && !vulnerable.includes(recipe.vulnerable)) setVulnerable((v) => (v ? v + "\n" : "") + recipe.vulnerable);
    if (recipe.safe && !safe.includes(recipe.safe)) setSafe((s) => (s ? s + "\n" : "") + recipe.safe);
    setHelp(false);
  }

  const cwe = meta.cwes.find((c) => c.id === cweText.trim().toUpperCase());
  const vOk = matches.v ? vList.filter((_, i) => matches.v!.includes(i + 1)).length : 0;
  const sBad = matches.s ? sList.filter((_, i) => matches.s!.includes(i + 1)).length : 0;
  const ready = !!(draft.title && draft.pattern && draft.languages?.length && cweText);
  const files = (draft.files || []).join(", ");

  return (
    <div className="card">
      <div className="card-head">
        <div className="grow">
          <h2 className="break">{isNew ? t("New rule") : draft.title}</h2>
          {!isNew && <div className="row tiny muted" style={{ marginTop: 3 }}>
            <span className="ltr mono">{draft.id}</span>
            <Badge>{draft.origin}</Badge>
            {draft.edited && <Badge tone="warn">{t("edited")}</Badge>}
            {!draft.enabled && <Badge tone="bad">{t("off")}</Badge>}
            {draft.file && <span className="ltr">{draft.file}</span>}
          </div>}
        </div>
        {!isNew && <Switch checked={!!draft.enabled} onChange={() => action("toggle")} label={draft.enabled ? t("On") : t("Off")} />}
        <Button size="sm" icon="help" onClick={() => setHelp(true)}>{t("Regex help")}</Button>
      </div>

      {draft.note && <div style={{ padding: "10px 16px 0" }}><Notice tone="info">{draft.note}</Notice></div>}

      <section className="editor-section">
        <div className="head"><span className="section-num">1</span><h3>{t("What should the rule find?")}</h3></div>
        <div className="grid-2">
          <Field label={t("Title")} hint={t("Short, shown in the findings list. Example: SQL query built from request input")}>
            <input className="input" value={draft.title} onChange={(e: Event) => set({ title: (e.target as HTMLInputElement).value })} />
          </Field>
          <Field label={t("Weakness (CWE)")} hint={cwe ? `${cwe.name}${cwe.owasp ? " · " + cwe.owasp : ""}` : t("Type a number like 89 or pick from the list")}>
            <input className="input ltr" list="cwe-list" value={cweText} onChange={(e: Event) => { setCweText((e.target as HTMLInputElement).value); setReport(null); }} placeholder="CWE-89" />
            <datalist id="cwe-list">{meta.cwes.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</datalist>
          </Field>
        </div>
        <div className="grid-2" style={{ marginTop: 12 }}>
          <Field label={t("Languages")} hint={t("TypeScript also uses the JavaScript rules, and Kotlin the Java rules. 'any' means every file.")}>
            <div className="row" style={{ gap: 6 }}>
              {meta.languages.map((language) => {
                const on = draft.languages?.includes(language);
                return <button key={language} type="button" className={`chip clickable ${on ? "on" : ""}`}
                  onClick={() => set({ languages: on ? draft.languages!.filter((l) => l !== language) : [...(draft.languages || []), language] })}>{LANGUAGE_NAMES[language] || language}</button>;
              })}
            </div>
          </Field>
          <div className="stack-12">
            <Field label={t("Severity")}>
              <div className="row" style={{ gap: 6 }}>
                {SEVERITIES.map((severity) => (
                  <button key={severity} type="button" className={`chip clickable ${draft.severity === severity ? "on" : ""}`} onClick={() => set({ severity: severity as Severity })}>
                    <span className={`dot ${severity}`} />{pick(SEVERITY_LABEL[severity])}
                  </button>
                ))}
              </div>
            </Field>
            <Field label={t("Confidence: {0}%", Math.round((draft.confidence || 0) * 100))} hint={t("How often a match is a real problem. Lower it for rules that need a review.")}>
              <input type="range" min={0.1} max={1} step={0.05} value={draft.confidence} onChange={(e: Event) => set({ confidence: Number((e.target as HTMLInputElement).value) })} />
            </Field>
          </div>
        </div>
      </section>

      <section className="editor-section">
        <div className="head"><span className="section-num">2</span><h3>{t("The pattern")}</h3>
          <Button size="sm" icon="wand" onClick={() => setBuilder(true)}>{t("From an example…")}</Button>
          <Button size="sm" icon="book" onClick={() => setHelp(true)}>{t("Ready patterns")}</Button>
        </div>
        <PatternInput value={draft.pattern || ""} onChange={(pattern) => set({ pattern })} placeholder="\bexec\s*\(" />
        <div className="grid-2" style={{ marginTop: 14 }}>
          <Field label={t("Exclude (optional)")} hint={t("A line that also matches this is never reported, for example the safe variant.")}>
            <PatternInput value={draft.exclude || ""} onChange={(exclude) => set({ exclude })} compact placeholder="escapeshellarg|\?\s*\)" />
          </Field>
          <div className="stack-12">
            <Switch checked={!!draft.ignore_case} onChange={(ignore_case) => set({ ignore_case })} label={t("Ignore upper/lower case")} />
            <Switch checked={!!draft.code_only} onChange={(code_only) => set({ code_only })} label={t("Only in code, not inside strings")} />
            <Field label={t("Only these files (optional)")} hint={t("Name patterns separated by commas, like **/*.gradle, **/AndroidManifest.xml")}>
              <input className="input ltr" value={files} onChange={(e: Event) => set({ files: (e.target as HTMLInputElement).value.split(",").map((s) => s.trim()).filter(Boolean) })} />
            </Field>
          </div>
        </div>
        {(draft.extra_excludes || []).length > 0 && (
          <div className="small" style={{ marginTop: 10 }}>
            <strong>{t("Approved exclusions (learned from reviews)")}:</strong>
            {(draft.extra_excludes || []).map((x) => (
              <div key={x} className="row"><code className="ltr grow">{x}</code>
                <Button size="sm" kind="ghost" icon="trash" title={t("Remove")} onClick={async () => {
                  try { await api.post(`/api/rules/${encodeURIComponent(draft.id!)}/exclusions/remove`, { pattern: x }); onSaved(await api.get<Rule>(`/api/rules/${encodeURIComponent(draft.id!)}`)); }
                  catch (error) { toast((error as Error).message, "bad"); }
                }} />
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="editor-section">
        <div className="head"><span className="section-num">3</span><h3>{t("Examples, tested as you type")}</h3>{testing && <Spinner />}</div>
        <ErrorBox error={matches.error} />
        <div className="grid-2" style={{ alignItems: "start" }}>
          <Field label={<span><span style={{ color: "var(--bad)" }}>✗</span> {t("Vulnerable lines: must match")} {vList.length > 0 && matches.v && <Badge tone={vOk === vList.length ? "ok" : "bad"}>{vOk}/{vList.length}</Badge>}</span>}>
            <textarea className="textarea mono ltr" rows={4} value={vulnerable} onChange={(e: Event) => setVulnerable((e.target as HTMLTextAreaElement).value)} placeholder={'os.system("ping " + host)'} />
            <ExampleResults list={vList} matched={matches.v} expect pattern={draft.pattern || ""} ignoreCase={!!draft.ignore_case} />
          </Field>
          <Field label={<span><span style={{ color: "var(--ok)" }}>✓</span> {t("Safe lines: must not match")} {sList.length > 0 && matches.s && <Badge tone={sBad === 0 ? "ok" : "bad"}>{sList.length - sBad}/{sList.length}</Badge>}</span>}>
            <textarea className="textarea mono ltr" rows={4} value={safe} onChange={(e: Event) => setSafe((e.target as HTMLTextAreaElement).value)} placeholder={'subprocess.run(["ping", host])'} />
            <ExampleResults list={sList} matched={matches.s} expect={false} pattern={draft.pattern || ""} ignoreCase={!!draft.ignore_case} />
          </Field>
        </div>
        <details style={{ marginTop: 10 }}>
          <summary className="small dim" style={{ cursor: "pointer" }}>{t("Try it on any code (not saved)")}</summary>
          <textarea className="textarea mono ltr" rows={5} style={{ marginTop: 6 }} value={own} onChange={(e: Event) => setOwn((e.target as HTMLTextAreaElement).value)} placeholder={t("Paste code here")} />
          {oList.length > 0 && <div className="examples col" style={{ gap: 3, marginTop: 6 }}>
            {oList.map((line, index) => {
              const hit = matches.o?.includes(index + 1);
              return <div key={index} className={`ex ${hit ? "bad" : ""}`}><span className="mark">{hit ? "●" : ""}</span><span className="break"><Highlight text={line} pattern={draft.pattern || ""} ignoreCase={!!draft.ignore_case} /></span></div>;
            })}
          </div>}
        </details>
        {sid && (
          <div style={{ marginTop: 12 }}>
            <Button size="sm" icon="search" busy={projectBusy} disabled={!draft.pattern} onClick={tryProject}>{t("Run it on the open scan")}</Button>
            {project && (
              <div style={{ marginTop: 8 }}>
                <ErrorBox error={project.error} />
                {!project.error && <div className="small">{t("{0} matching lines", project.count)}{project.count > 50 && <Badge tone="warn">{t("probably too broad")}</Badge>}</div>}
                <div className="col" style={{ gap: 2, marginTop: 6, maxHeight: 240, overflow: "auto" }}>
                  {project.matches.slice(0, 100).map((m, i) => (
                    <div key={i} className="small ltr"><span className="muted">{m.file}:{m.line}</span> <code>{m.text}</code></div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="editor-section">
        <div className="head"><span className="section-num">4</span><h3>{t("What the user reads")}</h3></div>
        <div className="grid-2">
          <Field label={t("Why it is dangerous")}>
            <textarea className="textarea" rows={3} value={draft.message} onChange={(e: Event) => set({ message: (e.target as HTMLTextAreaElement).value })} />
          </Field>
          <Field label={t("How to fix it")}>
            <textarea className="textarea" rows={3} value={draft.fix} onChange={(e: Event) => set({ fix: (e.target as HTMLTextAreaElement).value })} />
          </Field>
        </div>
        {isNew && (
          <Field label={t("Rule id")} hint={t("Letters, digits, dots, dashes. Left empty, one is made for you.")}>
            <input className="input ltr" style={{ maxWidth: 300 }} value={draft.id} onChange={(e: Event) => set({ id: (e.target as HTMLInputElement).value })} placeholder="MY-PHP-89-001" />
          </Field>
        )}
      </section>

      <section className="editor-section">
        <div className="head"><span className="section-num">5</span><h3>{t("Check and save")}</h3></div>
        {report && (
          <div className="stack-8" style={{ marginBottom: 12 }}>
            <Notice tone={report.passed ? "ok" : "bad"}>{report.passed ? t("The rule passed every check.") : t("Fix the failed checks before saving.")}</Notice>
            {report.checks.map((check) => (
              <div key={check.name} className="row-nowrap small">
                <Icon name={check.passed ? "check" : "x"} className={check.passed ? "" : ""} />
                <strong style={{ minWidth: 110, color: check.passed ? "var(--ok)" : "var(--bad)" }}>{check.name}</strong>
                <span className="dim break grow">{check.detail}</span>
              </div>
            ))}
          </div>
        )}
        <div className="row">
          <Button icon="check" busy={checking} disabled={!ready} onClick={check}>{t("Check the rule")}</Button>
          <Button kind="primary" icon="check" busy={saving} disabled={!ready || (report !== null && !report.passed)} onClick={save}>{isNew ? t("Create the rule") : t("Save")}</Button>
          {!ready && <span className="small muted">{t("A title, a weakness, a language and a pattern are needed.")}</span>}
          <span className="spacer" />
          {!isNew && shipped && draft.edited && <Button kind="ghost" icon="refresh" onClick={() => action("reset")}>{t("Undo my changes")}</Button>}
          {!isNew && !shipped && <Button kind="danger" icon="trash" onClick={() => setAskDelete(true)}>{t("Delete")}</Button>}
        </div>
      </section>

      {help && <RegexHelp onClose={() => setHelp(false)} onInsert={(text) => { set({ pattern: (draft.pattern || "") + text }); }} onRecipe={useRecipe} />}
      {builder && <ExampleBuilder initial={vList[0] || ""} onClose={() => setBuilder(false)} onUse={(pattern, example) => {
        set({ pattern });
        if (example && !vList.includes(example)) setVulnerable((v) => (v ? v + "\n" : "") + example);
        setBuilder(false);
      }} />}
      {askDelete && <Confirm danger title={t("Delete this rule?")} confirm={t("Delete")} onClose={() => setAskDelete(false)} onConfirm={() => { setAskDelete(false); action("delete"); }}>
        <p>{t("The rule {0} is removed from your rules. This cannot be undone.", draft.id || "")}</p>
      </Confirm>}
    </div>
  );
}
