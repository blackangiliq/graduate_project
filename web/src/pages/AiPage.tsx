// AI Lab: the auditor (the AI reads the report and uses the analyzer's tools), the
// learning queue (rules the AI proposed, waiting for you) and the provider settings.
import { useEffect, useRef, useState } from "react";
import { api, eventText, followJob, q } from "../api";
import { Icon } from "../icons";
import { LANGUAGE_NAMES, getLang, t, when } from "../i18n";
import { Markdown } from "../markdown";
import { useApp, useLoad } from "../store";
import type { AiConfig, Candidate, Learning, Summary } from "../types";
import { Badge, Button, Confirm, Empty, ErrorBox, Field, Loading, Notice, Spinner, Switch, Tabs } from "../ui";

export function AiPage({ tab }: { tab: string }) {
  const { go } = useApp();
  return (
    <div className="page">
      <div className="page-head">
        <div className="grow">
          <h1>{t("AI Lab")}</h1>
          <p>{t("Give the AI the scan report and the analyzer's tools: it reads the code, checks findings, looks for what the rules missed, and writes new rules that pass the same checks as yours.")}</p>
        </div>
      </div>
      <Tabs value={tab} onChange={(id) => go(`ai/${id}`)} tabs={[
        { id: "auditor", label: t("Auditor"), icon: "spark" },
        { id: "learning", label: t("Learning"), icon: "flask" },
        { id: "provider", label: t("AI provider"), icon: "settings" },
      ]} />
      {tab === "auditor" && <Auditor />}
      {tab === "learning" && <LearningView />}
      {tab === "provider" && <ProviderView />}
    </div>
  );
}

interface Entry {
  kind: "user" | "say" | "tool" | "answer" | "error";
  text?: string;
  tool?: string;
  args?: unknown;
  result?: unknown;
  ok?: boolean;
}

const PROMPTS = [
  "Review the critical and high findings. Which are real and reachable? Mark the false alarms.",
  "Look through the code for weaknesses the rules missed, especially in request handlers and Android components.",
  "Check the keys and addresses in the API inventory. Which secrets are exposed and how bad is it?",
  "For each real weakness the rules did not find, write a detection rule, check it, and propose it.",
  "Summarise the security of this project for a manager: the three most important fixes.",
];

const TOOL_LABEL: Record<string, string> = {
  overview: "Read the scan overview", list_findings: "Listed findings", get_finding: "Opened a finding",
  list_files: "Listed files", read_file: "Read a file", search_code: "Searched the code",
  list_apis: "Read the API inventory", app_facts: "Read the app facts", test_regex: "Tested a pattern",
  check_rule: "Checked a rule", propose_rule: "Proposed a rule", set_verdict: "Recorded a verdict",
  add_finding: "Added a finding",
};

function Auditor() {
  const { sid, meta, go, toast } = useApp();
  const summary = useLoad(() => (sid ? api.get<Summary>(`/api/scans/${sid}`) : Promise.resolve(null)), [sid]);
  const [session, setSession] = useState<string | null>(null);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [job, setJob] = useState("");
  const [permissions, setPermissions] = useState({ verdicts: false, findings: false, activate_rules: false });
  const [maxSteps, setMaxSteps] = useState(12);
  const [changes, setChanges] = useState<Record<string, unknown[]> | null>(null);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    try {
      const draft = JSON.parse(sessionStorage.getItem("sca.auditDraft") || "null");
      if (draft?.message) { setMessage(draft.message); sessionStorage.removeItem("sca.auditDraft"); }
    } catch { /* ignore */ }
  }, []);

  useEffect(() => { setSession(null); setEntries([]); setChanges(null); }, [sid]);
  useEffect(() => { end.current?.scrollIntoView({ block: "end", behavior: "smooth" }); }, [entries.length]);

  async function send(text = message) {
    if (!text.trim() || !sid) return;
    setEntries((list) => [...list, { kind: "user", text }]);
    setMessage("");
    setBusy(true);
    try {
      const started = await api.post<{ job: string; session: string }>("/api/ai/audit", { sid, message: text, session, permissions, max_steps: maxSteps, lang: getLang() });
      setSession(started.session);
      setJob(started.job);
      const final = await followJob(started.job, (_, fresh) => {
        const add: Entry[] = [];
        for (const event of fresh) {
          const data = (event.data || {}) as Record<string, unknown>;
          if (event.kind === "tool") add.push({ kind: "tool", tool: String(data.tool || ""), args: data.args, result: data.result, ok: data.ok !== false });
          else if (event.kind === "say" && data.text && !data.final) add.push({ kind: "say", text: String(data.text) });
        }
        if (add.length) setEntries((list) => [...list, ...add]);
      });
      if (final.state === "done") {
        const result = (final.result || {}) as Record<string, unknown>;
        setEntries((list) => [...list, { kind: "answer", text: String(result.answer || "") }]);
        setChanges((result.changes as Record<string, unknown[]>) || null);
        const changed = result.changes as Record<string, unknown[]> | undefined;
        if (changed && (changed.verdicts?.length || changed.findings?.length)) summary.reload();
      } else {
        setEntries((list) => [...list, { kind: "error", text: final.error || t("The auditor stopped.") }]);
      }
    } catch (error) {
      setEntries((list) => [...list, { kind: "error", text: (error as Error).message }]);
    } finally {
      setBusy(false);
      setJob("");
    }
  }

  if (!sid) return <Empty title={t("Open a scan first")} icon="results"><p>{t("The auditor works on one scan report.")}</p><Button kind="primary" onClick={() => go("scan")}>{t("New scan")}</Button></Empty>;
  if (meta?.features?.audit === false) return <Notice tone="warn">{t("The auditor is not available on this server.")}</Notice>;
  if (!meta?.ai?.configured) {
    return <Notice tone="warn"><div className="row"><span className="grow">{t("No AI provider is set up yet. Ollama runs a model on this computer; a cloud provider needs an API key.")}</span><Button size="sm" onClick={() => go("ai/provider")}>{t("Set up a provider")}</Button></div></Notice>;
  }
  const s = summary.data;
  return (
    <div className="split" style={{ gridTemplateColumns: "1fr minmax(260px, 320px)" }}>
      <div className="card">
        <div className="card-head">
          <Icon name="spark" />
          <h3 className="grow ellipsis">{s ? t("Auditing {0} — grade {1}, {2} findings", s.target_name, s.grade, s.total) : t("Auditor")}</h3>
          {session && <Button size="sm" kind="ghost" icon="refresh" onClick={() => { setSession(null); setEntries([]); setChanges(null); }}>{t("New conversation")}</Button>}
        </div>
        <div className="card-body" style={{ minHeight: 360, maxHeight: "calc(100vh - 380px)", overflowY: "auto" }}>
          {!entries.length && (
            <div className="stack-12">
              <p className="dim">{t("Ask anything about this scan, or start with one of these:")}</p>
              <div className="col">
                {PROMPTS.map((prompt) => <button key={prompt} className="sample-card" onClick={() => send(t(prompt))}>{t(prompt)}</button>)}
              </div>
            </div>
          )}
          <div className="chat">
            {entries.map((entry, index) => {
              if (entry.kind === "user") return <div key={index} className="msg user">{entry.text}</div>;
              if (entry.kind === "say") return <div key={index} className="tool-call" style={{ borderStyle: "solid" }}><Icon name="spark" size={13} /> <span className="dim">{entry.text}</span></div>;
              if (entry.kind === "tool") {
                return (
                  <details key={index} className="tool-call">
                    <summary><Icon name={entry.ok ? "check" : "x"} size={13} /><strong>{t(TOOL_LABEL[entry.tool || ""] || entry.tool || "")}</strong>
                      <code className="ltr tiny muted ellipsis" style={{ maxWidth: 360 }}>{summarise(entry.args)}</code></summary>
                    <pre className="block">{JSON.stringify({ args: entry.args, result: entry.result }, null, 2)}</pre>
                  </details>
                );
              }
              if (entry.kind === "error") return <Notice key={index} tone="bad">{entry.text}</Notice>;
              return <div key={index} className="msg ai"><Markdown text={entry.text || ""} /></div>;
            })}
            {busy && <div className="row small dim"><Spinner />{t("The AI is working…")}{job && <Button size="sm" kind="ghost" icon="stop" onClick={() => api.post(`/api/jobs/${job}/cancel`).catch(() => undefined)}>{t("Stop")}</Button>}</div>}
            <div ref={end} />
          </div>
        </div>
        <div style={{ padding: 12, borderTop: "1px solid var(--border)" }}>
          <div className="row-nowrap">
            <textarea className="textarea" rows={2} style={{ minHeight: 44 }} placeholder={t("Ask the auditor…")} value={message}
              onChange={(e: Event) => setMessage((e.target as HTMLTextAreaElement).value)}
              onKeyDown={(e: KeyboardEvent) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (!busy) send(); } }} />
            <Button kind="primary" icon="send" disabled={busy || !message.trim()} onClick={() => send()} title={t("Send")} />
          </div>
        </div>
      </div>

      <div className="stack-12">
        <div className="card card-pad stack-12">
          <h3>{t("What the AI may do")}</h3>
          <p className="small dim">{t("It can always read the report and the code, search, and test patterns. These need your permission:")}</p>
          <Switch checked={permissions.verdicts} onChange={(v) => setPermissions({ ...permissions, verdicts: v })} label={t("Mark findings real or false")} />
          <Switch checked={permissions.findings} onChange={(v) => setPermissions({ ...permissions, findings: v })} label={t("Add findings the rules missed")} />
          <Switch checked={permissions.activate_rules} onChange={(v) => setPermissions({ ...permissions, activate_rules: v })} label={t("Turn on rules that pass every check")} />
          <p className="tiny muted">{t("Without the last one, new rules wait for your approval in Learning.")}</p>
          <Field label={t("Steps per request: {0}", maxSteps)}>
            <input type="range" min={4} max={30} value={maxSteps} onChange={(e: Event) => setMaxSteps(Number((e.target as HTMLInputElement).value))} />
          </Field>
          <div className="tiny muted">{meta.ai.label}{meta.ai.local ? ` · ${t("on this computer")}` : ` · ${t("cloud: code snippets are sent, secrets masked")}`}</div>
        </div>
        {changes && (
          <div className="card card-pad stack-8">
            <h3>{t("Changes made")}</h3>
            <div className="small">{t("Verdicts")}: {changes.verdicts?.length || 0}</div>
            <div className="small">{t("New findings")}: {changes.findings?.length || 0}</div>
            <div className="small">{t("Rules proposed")}: {changes.candidates?.length || 0}</div>
            <div className="small">{t("Rules turned on")}: {changes.activated?.length || 0}</div>
            <div className="row">
              {(changes.verdicts?.length || changes.findings?.length) ? <Button size="sm" onClick={() => go(`results/${sid}/findings`)}>{t("See the findings")}</Button> : null}
              {changes.candidates?.length ? <Button size="sm" onClick={() => { toast(t("Opened the learning queue"), "info"); go("ai/learning"); }}>{t("Review the rules")}</Button> : null}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function summarise(args: unknown): string {
  if (!args || typeof args !== "object") return "";
  return Object.entries(args as Record<string, unknown>).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(" ").slice(0, 120);
}

function CandidateCard({ candidate, onDecide, busy }: { candidate: Candidate; onDecide?: (approve: boolean) => void; busy?: boolean }) {
  const report = candidate.validation;
  return (
    <div className="card card-pad stack-8">
      <div className="row">
        <strong className="grow break">{candidate.title || candidate.rule_id || candidate.id}</strong>
        {candidate.cwe && <Badge tone="outline">{candidate.cwe}</Badge>}
        {(candidate.languages || []).map((l) => <Badge key={l}>{LANGUAGE_NAMES[l] || l}</Badge>)}
        <Badge tone={candidate.kind === "rule" ? "accent" : "info"}>{candidate.kind === "rule" ? t("new rule") : t("exclusion")}</Badge>
      </div>
      {candidate.pattern && <code className="ltr break" style={{ display: "block" }}>{candidate.pattern}</code>}
      {candidate.kind !== "rule" && candidate.exclude && <div className="small">{t("Exclude")}: <code className="ltr">{candidate.exclude}</code> {candidate.rule_id && <span className="muted">→ {candidate.rule_id}</span>}</div>}
      {candidate.message && <p className="small dim break">{candidate.message}</p>}
      {candidate.evidence?.snippet && <div className="small">{t("Learned from")}: <span className="ltr muted">{candidate.evidence.file}:{candidate.evidence.line}</span><pre className="block small" style={{ marginTop: 4 }}>{candidate.evidence.snippet}</pre></div>}
      {report && (
        <details>
          <summary className="small" style={{ cursor: "pointer" }}>{report.passed ? <Badge tone="ok">{t("passed {0} checks", report.checks.length)}</Badge> : <Badge tone="bad">{t("failed checks")}</Badge>}</summary>
          <div className="col" style={{ gap: 3, marginTop: 6 }}>
            {report.checks.map((c) => <div key={c.name} className="small row-nowrap"><span style={{ color: c.passed ? "var(--ok)" : "var(--bad)", width: 14 }}>{c.passed ? "✓" : "✗"}</span><strong style={{ minWidth: 100 }}>{c.name}</strong><span className="dim break">{c.detail}</span></div>)}
          </div>
        </details>
      )}
      <div className="row tiny muted"><span className="grow">{candidate.source} · {candidate.origin} · {when(candidate.created_at)}</span>
        {onDecide && <>
          <Button size="sm" kind="ghost" icon="x" disabled={busy} onClick={() => onDecide(false)}>{t("Reject")}</Button>
          <Button size="sm" kind="primary" icon="check" disabled={busy || report?.passed === false} onClick={() => onDecide(true)}>{t("Approve")}</Button>
        </>}
      </div>
    </div>
  );
}

function LearningView() {
  const { sid, toast, meta, go } = useApp();
  const data = useLoad(() => api.get<Learning>("/api/learning"), []);
  const [busy, setBusy] = useState("");
  const [progress, setProgress] = useState("");
  const [remove, setRemove] = useState<string | null>(null);

  async function run(path: string, body: unknown, label: string) {
    setBusy(label);
    setProgress(t("Starting…"));
    try {
      const { job } = await api.post<{ job: string }>(path, body);
      const final = await followJob(job, (_, fresh) => { if (fresh.length) setProgress(eventText(fresh[fresh.length - 1])); });
      if (final.state === "done") toast(t("Done. New proposals are listed below."), "ok");
      else toast(final.error || t("Stopped."), "bad");
      data.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
      setProgress("");
    }
  }

  async function decide(id: string, approve: boolean) {
    setBusy(id);
    try {
      await api.post(`/api/learning/${encodeURIComponent(id)}/${approve ? "approve" : "reject"}`);
      toast(approve ? t("Approved: the rule is used from the next scan.") : t("Rejected."), "ok");
      data.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
    }
  }

  if (data.loading && !data.data) return <Loading />;
  if (data.error) return <ErrorBox error={data.error} onRetry={data.reload} />;
  const d = data.data!;
  const languages = Object.keys(d.coverage || {});
  const cwes = [...new Set(languages.flatMap((l) => Object.keys(d.coverage[l] || {})).concat(Object.values(d.gaps || {}).flat()))].sort((a, b) => Number(a.slice(4)) - Number(b.slice(4))).slice(0, 40);
  const aiReady = !!meta?.ai?.configured;

  return (
    <div className="stack-16">
      <div className="card">
        <div className="card-head"><h3>{t("Teach the analyzer")}</h3>{busy && !d.pending.some((c) => c.id === busy) && <span className="row small dim"><Spinner />{progress}</span>}</div>
        <div className="card-body">
          {!aiReady && <Notice tone="warn"><div className="row"><span className="grow">{t("Learning needs an AI provider.")}</span><Button size="sm" onClick={() => go("ai/provider")}>{t("Set up a provider")}</Button></div></Notice>}
          <div className="grid-3" style={{ marginTop: aiReady ? 0 : 12 }}>
            <div className="stack-8"><strong>{t("From the open scan")}</strong><p className="small dim">{t("What the AI found and the rules missed becomes rule proposals.")}</p>
              <Button disabled={!aiReady || !sid || !!busy} onClick={() => run("/api/learning/from-scan", { sid }, "scan")}>{t("Learn from this scan")}</Button></div>
            <div className="stack-8"><strong>{t("From your reviews")}</strong><p className="small dim">{t("False alarms you dismissed become exclusions for the rules that raised them.")}</p>
              <Button disabled={!aiReady || !!busy} onClick={() => run("/api/learning/from-feedback", {}, "feedback")}>{t("Learn from my reviews")}</Button></div>
            <div className="stack-8"><strong>{t("Fill coverage gaps")}</strong><p className="small dim">{t("For each language, the AI writes rules for common weaknesses that have none yet.")}</p>
              <Button disabled={!aiReady || !!busy} onClick={() => run("/api/learning/bootstrap", { languages: "all", cwes: null }, "bootstrap")}>{t("Fill the gaps")}</Button></div>
          </div>
        </div>
      </div>

      <div>
        <h2 style={{ marginBottom: 10 }}>{t("Waiting for your approval")} <Badge>{d.pending.length}</Badge></h2>
        {d.pending.length ? <div className="grid-2" style={{ alignItems: "start" }}>{d.pending.map((c) => <CandidateCard key={c.id} candidate={c} busy={busy === c.id} onDecide={(ok) => decide(c.id, ok)} />)}</div>
          : <Empty title={t("Nothing is waiting")} icon="check" />}
      </div>

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-head"><h3>{t("Learned rules")}</h3><Badge>{d.learned.length}</Badge></div>
          <div className="card-body col">
            {d.learned.length ? d.learned.map((rule) => (
              <div key={String(rule.id)} className="row">
                <div className="grow"><div style={{ fontWeight: 600 }}>{String(rule.title || rule.id)}</div><code className="tiny ltr muted">{String(rule.id)}</code></div>
                <Button size="sm" kind="ghost" onClick={() => go(`rules/${encodeURIComponent(String(rule.id))}`)}>{t("Open")}</Button>
                <Button size="sm" kind="ghost" icon="trash" title={t("Remove")} onClick={() => setRemove(String(rule.id))} />
              </div>
            )) : <span className="small muted">{t("No learned rules yet.")}</span>}
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h3>{t("Coverage: rules per language and weakness")}</h3></div>
          <div className="card-body" style={{ overflowX: "auto" }}>
            <table className="table" style={{ fontSize: 12 }}>
              <thead><tr><th>CWE</th>{languages.map((l) => <th key={l}>{LANGUAGE_NAMES[l] || l}</th>)}</tr></thead>
              <tbody>
                {cwes.map((cwe) => (
                  <tr key={cwe}><td className="nowrap">{cwe}</td>
                    {languages.map((l) => {
                      const n = d.coverage[l]?.[cwe] || 0;
                      const gap = (d.gaps[l] || []).includes(cwe);
                      return <td key={l}><span className="heat" style={{ background: n ? `color-mix(in srgb, var(--accent) ${Math.min(80, 15 + n * 12)}%, transparent)` : gap ? "var(--warn-soft)" : "transparent", color: gap ? "var(--warn)" : undefined }}>{n || (gap ? "!" : "·")}</span></td>;
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="tiny muted" style={{ marginTop: 6 }}>{t("! = a common weakness with no rule yet for that language.")}</div>
          </div>
        </div>
      </div>

      {!!d.rejected.length && (
        <details>
          <summary style={{ cursor: "pointer" }}><strong>{t("Rejected by the checks")}</strong> <Badge>{d.rejected.length}</Badge></summary>
          <div className="grid-2" style={{ marginTop: 10, alignItems: "start" }}>{d.rejected.slice(0, 20).map((c) => <CandidateCard key={c.id} candidate={c} />)}</div>
        </details>
      )}
      {remove && <Confirm danger title={t("Remove this learned rule?")} confirm={t("Remove")} onClose={() => setRemove(null)} onConfirm={async () => {
        const id = remove; setRemove(null);
        try { await api.del(`/api/learning/learned/${encodeURIComponent(id)}`); toast(t("Removed."), "ok"); data.reload(); } catch (error) { toast((error as Error).message, "bad"); }
      }}><p className="ltr">{remove}</p></Confirm>}
    </div>
  );
}

function ProviderView() {
  const { toast, reloadMeta } = useApp();
  const config = useLoad(() => api.get<AiConfig>("/api/ai/config"), []);
  const [preset, setPreset] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [key, setKey] = useState("");
  const [save, setSave] = useState(true);
  const [models, setModels] = useState<string[]>([]);
  const [busy, setBusy] = useState("");
  const [status, setStatus] = useState<{ ok: boolean; message: string } | null>(null);

  useEffect(() => {
    if (!config.data) return;
    setPreset(config.data.config.preset);
    setBaseUrl(config.data.config.base_url);
    setModel(config.data.config.model);
    setStatus(config.data.status);
  }, [config.data]);

  async function loadModels() {
    setBusy("models");
    try {
      setModels((await api.get<{ models: string[] }>(`/api/ai/models${q({ preset, base_url: baseUrl })}`)).models || []);
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
    }
  }

  async function apply() {
    setBusy("save");
    try {
      await api.put("/api/ai/config", { preset, base_url: baseUrl, model, api_key: key || undefined, save });
      setKey("");
      const check = await api.post<{ ok: boolean; message: string }>("/api/ai/check");
      setStatus(check);
      toast(check.ok ? t("The AI provider is ready.") : check.message, check.ok ? "ok" : "bad");
      reloadMeta();
      config.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
    }
  }

  if (config.loading && !config.data) return <Loading />;
  if (config.error) return <ErrorBox error={config.error} onRetry={config.reload} />;
  const c = config.data!;
  const selected = c.presets[preset];
  const local = selected?.kind === "ollama" || /localhost|127\.0\.0\.1/.test(baseUrl);

  return (
    <div className="grid-2" style={{ alignItems: "start" }}>
      <div className="card card-pad stack-12">
        <Field label={t("Provider")}>
          <select className="select" value={preset} onChange={(e: Event) => { const p = (e.target as HTMLSelectElement).value; setPreset(p); setBaseUrl(c.presets[p]?.base_url || ""); setModels([]); }}>
            {Object.entries(c.presets).map(([id, p]) => <option key={id} value={id}>{p.label}</option>)}
          </select>
        </Field>
        <Field label={t("Server address")}><input className="input ltr" value={baseUrl} onChange={(e: Event) => setBaseUrl((e.target as HTMLInputElement).value)} /></Field>
        <Field label={t("Model")}>
          <div className="row-nowrap">
            <input className="input ltr" list="model-list" value={model} onChange={(e: Event) => setModel((e.target as HTMLInputElement).value)} placeholder="qwen2.5-coder:7b" />
            <datalist id="model-list">{models.map((m) => <option key={m} value={m} />)}</datalist>
            <Button icon="refresh" busy={busy === "models"} onClick={loadModels} title={t("List the models")} />
          </div>
        </Field>
        {!local && (
          <Field label={t("API key")} hint={c.config.has_key ? t("A key is saved. Leave empty to keep it.") : selected?.key_env ? t("Or set the environment variable {0}.", selected.key_env) : ""}>
            <input className="input ltr" type="password" autoComplete="off" value={key} onChange={(e: Event) => setKey((e.target as HTMLInputElement).value)} placeholder={c.config.has_key ? "••••••••" : ""} />
          </Field>
        )}
        <Switch checked={save} onChange={setSave} label={t("Remember these settings (the key is kept in the .env file of this computer)")} />
        <div className="row"><Button kind="primary" busy={busy === "save"} onClick={apply}>{t("Save and test")}</Button></div>
        {status && <Notice tone={status.ok ? "ok" : "warn"}>{status.message}</Notice>}
      </div>
      <div className="stack-12">
        <Notice tone={local ? "ok" : "warn"} icon="lock">
          {local ? t("A local model: the code never leaves this computer.") : t("A cloud provider: the code snippets under review are sent to it. Secrets the analyzer found are masked first. Use Ollama when the code must stay here.")}
        </Notice>
        <div className="card card-pad small dim stack-8">
          <strong>{t("What the AI is used for")}</strong>
          <span>• {t("Reviewing findings (real or false alarm) during a scan, when switched on in the scan settings.")}</span>
          <span>• {t("The deep scan: reading whole files for weaknesses the rules missed.")}</span>
          <span>• {t("The auditor and the learning of new rules in this AI Lab.")}</span>
          <span>• {t("The static scan never needs it.")}</span>
        </div>
      </div>
    </div>
  );
}
