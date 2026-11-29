// Rules: the library on one side, the guided editor on the other.
import { useEffect, useMemo, useRef, useState } from "react";
import { api, download, q } from "../api";
import { LANGUAGE_NAMES, num, t } from "../i18n";
import { useApp, useLoad } from "../store";
import type { Rule, RuleRow, RulesMeta } from "../types";
import { Badge, Button, Empty, ErrorBox, Loading, MenuButton, Modal, Notice, useDebounced } from "../ui";
import { RuleEditor, type Draft } from "./rules/RuleEditor";
import { RegexHelp } from "./rules/PatternTools";

export function RulesPage({ ruleId }: { ruleId?: string }) {
  const { go, sid, toast } = useApp();
  const meta = useLoad(() => api.get<RulesMeta>("/api/rules/meta"), []);
  const [origin, setOrigin] = useState("");
  const [language, setLanguage] = useState("");
  const [state, setState] = useState("");
  const [text, setText] = useState("");
  const search = useDebounced(text, 250);
  const list = useLoad(() => api.get<{ rules: RuleRow[]; summary: Record<string, unknown> }>(`/api/rules${q({ origin, language, state, q: search, kind: "pattern" })}`), [origin, language, state, search]);
  const [rule, setRule] = useState<Draft | null>(null);
  const [loadingRule, setLoadingRule] = useState(false);
  const [transfer, setTransfer] = useState(false);
  const [help, setHelp] = useState(false);
  const isNew = ruleId === "new";

  useEffect(() => {
    if (isNew) {
      let draft: Draft = {};
      try {
        draft = JSON.parse(sessionStorage.getItem("sca.ruleDraft") || "{}");
        sessionStorage.removeItem("sca.ruleDraft");
      } catch { /* ignore */ }
      setRule(draft);
      return;
    }
    if (!ruleId) { setRule(null); return; }
    setLoadingRule(true);
    api.get<Rule>(`/api/rules/${encodeURIComponent(ruleId)}`)
      .then(setRule).catch((e: Error) => { toast(e.message, "bad"); setRule(null); })
      .finally(() => setLoadingRule(false));
  }, [ruleId, isNew, toast]);

  const rows = list.data?.rules || [];
  const counts = useMemo(() => ({ total: rows.length, on: rows.filter((r) => r.enabled).length }), [rows]);

  async function bulk(enabled: boolean) {
    try {
      const data = await api.post<{ changed: number }>("/api/rules/state", { ids: rows.map((r) => r.id), enabled });
      toast(t("{0} rules changed", data.changed), "ok");
      list.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  if (meta.loading && !meta.data) return <div className="page"><Loading /></div>;
  if (meta.error) return <div className="page"><ErrorBox error={meta.error} onRetry={meta.reload} /></div>;
  const m = meta.data!;

  return (
    <div className="page">
      <div className="page-head">
        <div className="grow">
          <h1>{t("Rules")}</h1>
          <p>{t("Every pattern the analyzer checks. Edit a shipped rule (your change can be undone), switch rules off, or write your own with the guided editor.")}</p>
        </div>
        <Button icon="help" onClick={() => setHelp(true)}>{t("Regex help")}</Button>
        <MenuButton label={t("Import / export")} icon="download" items={[
          { label: t("Export my rules"), icon: "download", onClick: () => download(`/api/rules/export${q({ origin: "custom" })}`, "my-rules.yaml").catch((e: Error) => toast(e.message, "bad")) },
          { label: t("Export learned rules"), icon: "download", onClick: () => download(`/api/rules/export${q({ origin: "learned" })}`, "learned-rules.yaml").catch((e: Error) => toast(e.message, "bad")) },
          { label: t("Export the shown rules"), icon: "download", onClick: () => download(`/api/rules/export${q({ ids: rows.map((r) => r.id).join(",") })}`, "rules.yaml").catch((e: Error) => toast(e.message, "bad")) },
          { label: t("Import rules from YAML…"), icon: "upload", onClick: () => setTransfer(true) },
        ]} />
        <Button kind="primary" icon="plus" onClick={() => go("rules/new")}>{t("New rule")}</Button>
      </div>

      <div className="rule-layout">
        <div className="card">
          <div className="filters">
            <input className="input" style={{ width: "100%" }} placeholder={t("Search id, title, CWE, pattern…")} value={text} onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
            <select className="select" value={language} onChange={(e: Event) => setLanguage((e.target as HTMLSelectElement).value)} aria-label={t("Language")}>
              <option value="">{t("All languages")}</option>
              {m.languages.map((l) => <option key={l} value={l}>{LANGUAGE_NAMES[l] || l}</option>)}
            </select>
            <select className="select" value={origin} onChange={(e: Event) => setOrigin((e.target as HTMLSelectElement).value)} aria-label={t("Origin")}>
              <option value="">{t("All origins")}</option>
              <option value="builtin">{t("Built in")}</option>
              <option value="imported">{t("Imported")}</option>
              <option value="learned">{t("Learned")}</option>
              <option value="custom">{t("Mine")}</option>
            </select>
            <select className="select" value={state} onChange={(e: Event) => setState((e.target as HTMLSelectElement).value)} aria-label={t("State")}>
              <option value="">{t("On and off")}</option>
              <option value="enabled">{t("On")}</option>
              <option value="disabled">{t("Off")}</option>
              <option value="edited">{t("Edited")}</option>
            </select>
            <div className="row tiny muted" style={{ width: "100%" }}>
              <span className="grow">{t("{0} rules, {1} on", num(counts.total), num(counts.on))}</span>
              {rows.length > 0 && <>
                <button className="btn ghost sm" onClick={() => bulk(true)}>{t("All on")}</button>
                <button className="btn ghost sm" onClick={() => bulk(false)}>{t("All off")}</button>
              </>}
            </div>
          </div>
          <div className="rule-list">
            {list.loading && !list.data && <Loading />}
            <ErrorBox error={list.error} onRetry={list.reload} />
            {rows.map((row) => (
              <div key={row.id} className={`rule-item ${row.id === ruleId ? "selected" : ""} ${row.enabled ? "" : "off"}`} onClick={() => go(`rules/${encodeURIComponent(row.id)}`)}>
                <span className={`dot ${row.severity}`} style={{ marginTop: 6 }} />
                <div className="grow">
                  <div style={{ fontWeight: 600, lineHeight: 1.3 }} className="break">{row.title}</div>
                  <div className="row" style={{ gap: 5, marginTop: 3 }}>
                    <span className="id ltr">{row.id}</span>
                    {row.cwe && <Badge tone="outline">{row.cwe}</Badge>}
                    {row.origin === "learned" && <Badge tone="accent">{t("learned")}</Badge>}
                    {row.origin === "custom" && <Badge tone="info">{t("mine")}</Badge>}
                    {row.edited && <Badge tone="warn">{t("edited")}</Badge>}
                  </div>
                </div>
                <span className="tiny muted">{row.languages.map((l) => LANGUAGE_NAMES[l] || l).join(", ")}</span>
              </div>
            ))}
            {!list.loading && !rows.length && <Empty title={t("No rule matches")} icon="filter" />}
          </div>
        </div>
        <div>
          {loadingRule ? <div className="card"><Loading /></div> : rule ? (
            <RuleEditor key={isNew ? "new" : ruleId} rule={rule} meta={m} isNew={isNew} sid={sid || undefined}
              onSaved={(saved) => { list.reload(); setRule(saved); if (isNew) go(`rules/${encodeURIComponent(saved.id)}`); }}
              onDeleted={() => { list.reload(); go("rules"); }} />
          ) : (
            <div className="card card-pad stack-12">
              <h2>{t("Write a rule in five steps")}</h2>
              <ol className="stack-8" style={{ paddingInlineStart: 20, margin: 0 }}>
                <li>{t("Say what it finds: a title, the weakness (CWE), the languages and how severe it is.")}</li>
                <li>{t("Write the pattern. The coloured field explains every part; the buttons insert common pieces; \"From an example\" builds it from a line of code.")}</li>
                <li>{t("Give vulnerable and safe example lines. They are tested while you type.")}</li>
                <li>{t("Explain the danger and the fix in plain words.")}</li>
                <li>{t("Check the rule (speed, examples, false alarms on safe code) and save. It is used from the next scan.")}</li>
              </ol>
              <Notice tone="info">{t("The AI Lab can also write rules for you: it proposes a rule, the same checks run, and you approve it.")}</Notice>
              <div className="row"><Button kind="primary" icon="plus" onClick={() => go("rules/new")}>{t("New rule")}</Button><Button icon="spark" onClick={() => go("ai/learning")}>{t("AI Lab")}</Button></div>
            </div>
          )}
        </div>
      </div>
      {transfer && <ImportRules onClose={() => setTransfer(false)} onDone={() => { setTransfer(false); list.reload(); }} />}
      {help && <RegexHelp onClose={() => setHelp(false)} onRecipe={(recipe) => {
        try { sessionStorage.setItem("sca.ruleDraft", JSON.stringify({ title: recipe.title[0], pattern: recipe.pattern, cwe: recipe.cwe, languages: recipe.languages, examples_vulnerable: recipe.vulnerable ? [recipe.vulnerable] : [], examples_safe: recipe.safe ? [recipe.safe] : [] })); } catch { /* ignore */ }
        setHelp(false);
        if (ruleId === "new") window.location.reload(); else go("rules/new");
      }} />}
    </div>
  );
}

function ImportRules({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { toast } = useApp();
  const [yaml, setYaml] = useState("");
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const file = useRef<HTMLInputElement>(null);
  async function run() {
    setBusy(true);
    try {
      const data = await api.post<{ added: string[]; problems: string[] }>("/api/rules/import", { yaml });
      setProblems(data.problems || []);
      if (data.added.length) toast(t("{0} rules imported", data.added.length), "ok");
      if (!data.problems?.length) onDone();
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal wide title={t("Import rules")} onClose={onClose} footer={<>
      <Button onClick={() => file.current?.click()} icon="upload">{t("Choose a file")}</Button>
      <span className="spacer" />
      <Button onClick={onClose}>{t("Cancel")}</Button>
      <Button kind="primary" busy={busy} disabled={!yaml.trim()} onClick={run}>{t("Import")}</Button>
    </>}>
      <div className="stack-8">
        <p className="small dim">{t("Paste rules in YAML (the format of the export), or choose a .yaml file. Every rule is checked before it is added.")}</p>
        <input ref={file} type="file" accept=".yaml,.yml" hidden onChange={(e: Event) => { const f = (e.target as HTMLInputElement).files?.[0]; if (f) f.text().then(setYaml); }} />
        <textarea className="textarea mono ltr" rows={14} value={yaml} onChange={(e: Event) => setYaml((e.target as HTMLTextAreaElement).value)} />
        {problems.map((p) => <Notice key={p} tone="bad">{p}</Notice>)}
      </div>
    </Modal>
  );
}
