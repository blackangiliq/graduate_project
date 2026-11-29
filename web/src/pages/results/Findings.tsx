// Findings: a filterable list on one side and the selected finding on the other.
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api";
import { Icon } from "../../icons";
import { num, pick, SEVERITY_LABEL, STATUS_LABEL, t, TIER_LABEL } from "../../i18n";
import { useApp, useLoad } from "../../store";
import type { Finding, FindingDetail, ReviewResult, Summary } from "../../types";
import { SEVERITIES } from "../../types";
import { Badge, Button, CodeView, CopyButton, Empty, ErrorBox, Loading, SevBadge, routeValue } from "../../ui";

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function parseItem(item?: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (item || "").split("&")) {
    const [key, value] = part.split("=");
    if (key && value !== undefined) out[key] = decodeURIComponent(value);
  }
  return out;
}

export function Findings({ sid, summary, item, onScore }: {
  sid: string; summary: Summary; item?: string; onScore: (patch: Partial<Summary>) => void;
}) {
  const { go, lang } = useApp();
  const initial = parseItem(item);
  const list = useLoad(() => api.get<{ findings: Finding[] }>(`/api/scans/${sid}/findings?lang=${lang}`), [sid, lang]);
  const [text, setText] = useState(initial.q || "");
  const [severities, setSeverities] = useState<string[]>(initial.sev ? [initial.sev] : []);
  const [status, setStatus] = useState(initial.status || "active");
  const [tier, setTier] = useState("");
  const [file, setFile] = useState(initial.file || "");
  const [sort, setSort] = useState("risk");
  const [selected, setSelected] = useState<number | null>(initial.n ? Number(initial.n) : null);

  useEffect(() => {
    const next = parseItem(item);
    if (next.sev) setSeverities([next.sev]);
    if (next.file) setFile(next.file);
    if (next.n) setSelected(Number(next.n));
  }, [item]);

  const findings = list.data?.findings || [];
  const shown = useMemo(() => {
    const needle = text.trim().toLowerCase();
    const out = findings.filter((f) => {
      if (severities.length && !severities.includes(f.severity)) return false;
      if (status === "active" && (f.status === "dismissed" || f.status === "likely_false_positive")) return false;
      if (status !== "active" && status !== "all" && f.status !== status) return false;
      if (tier && f.tier !== tier) return false;
      if (file && f.file !== file) return false;
      if (needle && !`${f.title} ${f.file} ${f.cwe} ${f.rule_id} ${(f.rule_ids || []).join(" ")} ${f.snippet} ${f.kb_name || ""}`.toLowerCase().includes(needle)) return false;
      return true;
    });
    out.sort((a, b) =>
      sort === "file" ? a.file.localeCompare(b.file) || a.line - b.line
        : sort === "severity" ? SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.risk_score - a.risk_score
          : b.risk_score - a.risk_score || SEV_RANK[a.severity] - SEV_RANK[b.severity]);
    return out;
  }, [findings, text, severities, status, tier, file, sort]);

  useEffect(() => {
    if (selected === null && shown.length) setSelected(shown[0].n);
  }, [shown, selected]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const tag = (event.target as HTMLElement).tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (event.key !== "j" && event.key !== "k") return;
      const index = shown.findIndex((f) => f.n === selected);
      const next = shown[Math.max(0, Math.min(shown.length - 1, index + (event.key === "j" ? 1 : -1)))];
      if (next) {
        setSelected(next.n);
        document.getElementById(`finding-${next.n}`)?.scrollIntoView({ block: "nearest" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [shown, selected]);

  function updated(result: ReviewResult) {
    list.setData({ findings: findings.map((f) => (f.n === result.finding.n ? { ...f, ...result.finding } : f)) });
    onScore({ score: result.score, grade: result.grade, counts: result.counts, status: result.status });
  }

  if (list.loading && !list.data) return <Loading />;
  if (list.error) return <ErrorBox error={list.error} onRetry={list.reload} />;
  if (!findings.length) return <Empty title={t("No findings")} icon="check"><p>{t("The scan found nothing to report.")}</p></Empty>;

  const toggleSeverity = (severity: string) =>
    setSeverities((current) => (current.includes(severity) ? current.filter((s) => s !== severity) : [...current, severity]));

  return (
    <div className="split">
      <div className="card split-list">
        <div className="filters">
          <input className="input" style={{ flex: 1, minWidth: 140 }} placeholder={t("Search title, file, CWE…")} value={text}
            onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
          <select className="select" value={status} onChange={(e: Event) => setStatus((e.target as HTMLSelectElement).value)} aria-label={t("Status")}>
            <option value="active">{t("To fix")}</option>
            <option value="open">{pick(STATUS_LABEL.open)}</option>
            <option value="needs_review">{pick(STATUS_LABEL.needs_review)}</option>
            <option value="likely_false_positive">{pick(STATUS_LABEL.likely_false_positive)}</option>
            <option value="dismissed">{pick(STATUS_LABEL.dismissed)}</option>
            <option value="all">{t("All")}</option>
          </select>
          <select className="select" value={tier} onChange={(e: Event) => setTier((e.target as HTMLSelectElement).value)} aria-label={t("Evidence")}>
            <option value="">{t("Any evidence")}</option>
            <option value="confirmed">{pick(TIER_LABEL.confirmed)}</option>
            <option value="probable">{pick(TIER_LABEL.probable)}</option>
          </select>
          <select className="select" value={sort} onChange={(e: Event) => setSort((e.target as HTMLSelectElement).value)} aria-label={t("Sort")}>
            <option value="risk">{t("Highest risk first")}</option>
            <option value="severity">{t("By severity")}</option>
            <option value="file">{t("By file")}</option>
          </select>
          <div className="row" style={{ width: "100%", gap: 6 }}>
            {SEVERITIES.map((severity) => (
              <button key={severity} className={`chip clickable ${severities.includes(severity) ? "on" : ""}`} onClick={() => toggleSeverity(severity)}>
                <span className={`dot ${severity}`} />{pick(SEVERITY_LABEL[severity])} <span className="muted">{summary.counts[severity] || 0}</span>
              </button>
            ))}
            {file && <span className="chip on ltr">{file}<button className="x" onClick={() => setFile("")} aria-label={t("Clear")}>×</button></span>}
          </div>
          <div className="tiny muted" style={{ width: "100%" }}>{t("{0} of {1} shown", shown.length, findings.length)} · <span className="kbd">j</span>/<span className="kbd">k</span> {t("to move")}</div>
        </div>
        {shown.map((f) => (
          <div key={f.n} id={`finding-${f.n}`} className={`finding-row ${f.n === selected ? "selected" : ""} ${f.status === "dismissed" || f.status === "likely_false_positive" ? "muted-row" : ""}`}
            onClick={() => setSelected(f.n)} role="button" tabIndex={0}
            onKeyDown={(e: KeyboardEvent) => { if (e.key === "Enter") setSelected(f.n); }}>
            <span className={`dot ${f.severity}`} style={{ marginTop: 6 }} />
            <div className="grow">
              <div className="title">{f.title}</div>
              <div className="where ellipsis">{f.file}:{f.line}</div>
              <div className="row" style={{ marginTop: 4, gap: 5 }}>
                {f.cwe && <Badge tone="outline">{f.cwe}</Badge>}
                {f.tier === "confirmed" && <Badge tone="bad">{pick(TIER_LABEL.confirmed)}</Badge>}
                {f.status === "needs_review" && <Badge tone="warn">{pick(STATUS_LABEL.needs_review)}</Badge>}
                {f.user_verdict === "true_positive" && <Badge tone="ok">{t("You confirmed")}</Badge>}
                {f.status === "dismissed" && <Badge>{pick(STATUS_LABEL.dismissed)}</Badge>}
                {f.ai_verdict === "false_positive" && <Badge tone="info">{t("AI: false alarm")}</Badge>}
                {f.test_code && <Badge>{t("test code")}</Badge>}
              </div>
            </div>
            <span className="small muted nowrap" title={t("Risk")}>{num(f.risk_score, 1)}</span>
          </div>
        ))}
        {!shown.length && <Empty title={t("Nothing matches the filters")} icon="filter" />}
      </div>
      <div>
        {selected !== null ? <FindingPanel sid={sid} n={selected} onReviewed={updated} go={go} /> : <Empty title={t("Choose a finding")} />}
      </div>
    </div>
  );
}

function FindingPanel({ sid, n, onReviewed, go }: { sid: string; n: number; onReviewed: (r: ReviewResult) => void; go: (path: string) => void }) {
  const { toast, meta, lang } = useApp();
  const detail = useLoad(() => api.get<FindingDetail>(`/api/scans/${sid}/findings/${n}?lang=${lang}`), [sid, n, lang]);
  const [busy, setBusy] = useState("");

  async function review(verdict: "tp" | "fp" | "clear") {
    setBusy(verdict);
    try {
      const result = await api.post<ReviewResult>(`/api/scans/${sid}/findings/${n}/review`, { verdict });
      detail.setData({ ...(detail.data as FindingDetail), ...result.finding });
      onReviewed(result);
      toast(verdict === "fp" ? t("Dismissed. Later scans of this project remember it.") : verdict === "tp" ? t("Confirmed as a real weakness.") : t("Your decision was removed."), "ok");
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
    }
  }

  function askAi(f: FindingDetail) {
    try {
      sessionStorage.setItem("sca.auditDraft", JSON.stringify({ sid, message: t("Check finding #{0} ({1} in {2}:{3}). Is it real and reachable? Look at the code around it and tell me how to fix it.", f.n, f.title, f.file, f.line) }));
    } catch { /* ignore */ }
    go("ai/auditor");
  }

  function makeRule(f: FindingDetail) {
    try {
      sessionStorage.setItem("sca.ruleDraft", JSON.stringify({
        title: f.title, cwe: f.cwe, severity: f.severity, languages: f.language ? [f.language] : [],
        examples_vulnerable: [f.snippet.trim()], message: f.description, fix: f.fix,
      }));
    } catch { /* ignore */ }
    go("rules/new");
  }

  if (detail.loading && !detail.data) return <div className="card"><Loading /></div>;
  if (detail.error) return <ErrorBox error={detail.error} onRetry={detail.reload} />;
  const f = detail.data;
  if (!f) return null;
  const reviewed = f.user_verdict === "true_positive" ? "tp" : f.user_verdict === "false_positive" ? "fp" : "";
  const canReview = meta?.features?.reviews !== false;
  const why = f.explanation?.why || f.description || f.cwe_info?.description || "";
  const fix = f.explanation?.fix || f.fix || f.cwe_info?.fix || "";
  let column = f.code?.column || undefined;
  if (!column && f.focus && f.code) {             // highlight the value the finding is about
    const line = f.code.lines[f.code.highlight[0] - f.code.start] || "";
    const at = line.indexOf(f.focus);
    if (at >= 0) column = [at + 1, at + 1 + f.focus.length];
  }

  return (
    <div className="card">
      <div className="card-body stack-12">
        <div className="row-nowrap" style={{ alignItems: "flex-start" }}>
          <div className="grow">
            <div className="row" style={{ marginBottom: 6 }}>
              <SevBadge severity={f.severity} />
              {f.cwe && <Badge tone="outline" title={f.kb_name}>{f.cwe}{f.kb_name ? ` · ${f.kb_name}` : ""}</Badge>}
              {f.owasp && <Badge tone="outline">{f.owasp}</Badge>}
              {f.owasp_mobile && <Badge tone="outline">{f.owasp_mobile}</Badge>}
              {f.masvs && <Badge tone="outline">{f.masvs}</Badge>}
              <Badge tone={f.tier === "confirmed" ? "bad" : "warn"}>{pick(TIER_LABEL[f.tier] || [f.tier, f.tier])}</Badge>
            </div>
            <h2 className="break">{f.title}</h2>
            <div className="small muted ltr" style={{ marginTop: 3 }}>{f.file}:{f.line}{f.location_kind && f.location_kind !== "source" ? ` · ${f.location_kind}` : ""}{f.member ? ` · ${f.member}` : ""}</div>
          </div>
          <div style={{ textAlign: "end" }}>
            <div style={{ fontSize: 22, fontWeight: 800 }}>{num(f.risk_score, 1)}</div>
            <div className="tiny muted">{t("risk of 10")}</div>
          </div>
        </div>

        {canReview && (
          <div className="row">
            <Button size="sm" kind={reviewed === "tp" ? "primary" : ""} icon="check" busy={busy === "tp"} onClick={() => review("tp")}>{t("Real weakness")}</Button>
            <Button size="sm" kind={reviewed === "fp" ? "primary" : ""} icon="x" busy={busy === "fp"} onClick={() => review("fp")}>{t("False alarm")}</Button>
            {reviewed && <Button size="sm" kind="ghost" busy={busy === "clear"} onClick={() => review("clear")}>{t("Undo my decision")}</Button>}
            <span className="spacer" />
            {meta?.features?.ai !== false && <Button size="sm" icon="spark" onClick={() => askAi(f)}>{t("Ask the AI")}</Button>}
            {meta?.features?.rules !== false && <Button size="sm" icon="wand" onClick={() => makeRule(f)}>{t("Make a rule")}</Button>}
          </div>
        )}

        {f.code?.lines?.length ? (
          <CodeView file={f.code.file} lines={f.code.lines} start={f.code.start} highlight={f.code.highlight} column={column}
            actions={<><CopyButton text={f.snippet} /><Button size="sm" kind="ghost" icon="external" title={t("Open the file")} onClick={() => go(`results/${sid}/files/path=${routeValue(f.file)}&line=${f.line}`)} /></>} />
        ) : f.snippet ? <pre className="block">{f.snippet}</pre> : null}

        <div className="detail-section">
          <h3>{t("What is wrong")}</h3>
          <p className="break" style={{ whiteSpace: "pre-wrap" }}>{why}</p>
          {f.explanation?.finding_description && f.explanation.finding_description !== why && <p className="small dim break">{f.explanation.finding_description}</p>}
        </div>
        {fix && (
          <div className="detail-section">
            <h3>{t("How to fix it")}</h3>
            <p className="break" style={{ whiteSpace: "pre-wrap" }}>{fix}</p>
          </div>
        )}
        {(f.ai_verdict || f.ai_explanation) && (
          <div className="detail-section notice info" style={{ display: "block" }}>
            <div className="row" style={{ marginBottom: 4 }}><Icon name="spark" /><strong>{t("AI review")}</strong>
              {f.ai_verdict && <Badge tone={f.ai_verdict === "true_positive" ? "bad" : f.ai_verdict === "false_positive" ? "ok" : "warn"}>{f.ai_verdict.replace(/_/g, " ")}</Badge>}
              {f.ai_confidence !== null && f.ai_confidence !== undefined && <span className="small muted">{num(f.ai_confidence * 100)}%</span>}
              {f.ai_model && <span className="tiny muted">{f.ai_model}</span>}
            </div>
            {f.ai_explanation && <p className="break small">{f.ai_explanation}</p>}
            {f.ai_fix && <p className="break small"><strong>{t("Suggested fix")}:</strong> {f.ai_fix}</p>}
          </div>
        )}
        <div className="detail-section">
          <h3>{t("Why the analyzer reports it")}</h3>
          <dl className="kv">
            <dt>{t("Rules")}</dt><dd className="ltr break">{f.rule_ids.map((rule, i) => (
              <span key={rule}>{i ? ", " : ""}<a style={{ cursor: "pointer" }} onClick={() => go(`rules/${encodeURIComponent(rule)}`)}>{rule}</a></span>
            ))}</dd>
            <dt>{t("Engines")}</dt><dd>{f.engines.join(", ")}</dd>
            <dt>{t("Confidence")}</dt><dd>{num(f.confidence * 100)}%{f.ml_score !== null && f.ml_score !== undefined ? ` · ML ${num(f.ml_score * 100)}%` : ""}</dd>
            {f.tainted && <><dt>{t("Input traced")}</dt><dd>{t("User input reaches this line")}</dd></>}
            {!!f.evidence?.length && <><dt>{t("Evidence")}</dt><dd>{f.evidence.join(" · ")}</dd></>}
            <dt>{t("Status")}</dt><dd>{pick(STATUS_LABEL[f.status] || [f.status, f.status])}</dd>
          </dl>
        </div>
        {!!f.cwe_info?.references?.length && (
          <div className="detail-section">
            <h3>{t("References")}</h3>
            <ul style={{ margin: 0, paddingInlineStart: 18 }}>
              {f.cwe_info.references.map((ref) => <li key={ref} className="small ltr break">{/^https?:/.test(ref) ? <a href={ref} target="_blank" rel="noreferrer noopener">{ref}</a> : ref}</li>)}
            </ul>
          </div>
        )}
        {f.text && <details className="small"><summary className="dim" style={{ cursor: "pointer" }}>{t("Full explanation")}</summary><pre className="block" style={{ marginTop: 6 }}>{f.text}</pre></details>}
      </div>
    </div>
  );
}
