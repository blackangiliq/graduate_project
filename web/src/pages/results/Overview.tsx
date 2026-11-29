import { useState } from "react";
import { getLang, LANGUAGE_NAMES, num, pick, STATUS_LABEL, t, TIER_LABEL } from "../../i18n";
import { useApp } from "../../store";
import type { Summary } from "../../types";
import { Badge, Bar, Button, Notice, routeValue } from "../../ui";

export function Overview({ summary: s, open }: { summary: Summary; open: (tab: string, extra?: string) => void }) {
  const [log, setLog] = useState(false);
  const [allRules, setAllRules] = useState(false);
  const { go } = useApp();
  const owaspMax = Math.max(1, ...s.owasp.map((x) => x.count));
  const filesMax = Math.max(1, ...s.top_files.map((x) => x.count));
  const languages = Object.entries(s.languages || {});
  const langMax = Math.max(1, ...languages.map(([, n]) => n));
  const notes = Object.entries(s.engine_notes || {});
  const aiNote = typeof s.ai?.llm === "string" ? (s.ai.llm as string) : "";

  return (
    <div className="stack-16">
      {s.total === 0 && <Notice tone="ok">{t("No weaknesses were found with the active rules and engines.")}</Notice>}
      <div className="grid-4">
        <div className="card stat"><div className="n">{num(s.status.open || 0)}</div><div className="l">{pick(STATUS_LABEL.open)}</div></div>
        <div className="card stat"><div className="n">{num(s.tiers.confirmed || 0)}</div><div className="l">{pick(TIER_LABEL.confirmed)}</div></div>
        <div className="card stat"><div className="n">{num(s.status.needs_review || 0)}</div><div className="l">{pick(STATUS_LABEL.needs_review)}</div></div>
        <div className="card stat"><div className="n">{num((s.status.dismissed || 0) + (s.status.likely_false_positive || 0))}</div><div className="l">{t("Dismissed or likely false")}</div></div>
      </div>

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-head"><h3>{t("OWASP Top 10 categories")}</h3></div>
          <div className="card-body">
            {s.owasp.length ? s.owasp.map((item) => (
              <div key={item.id} className="bar-row">
                <span className="ellipsis" title={item.name}><strong>{item.id}</strong> {item.name}</span>
                <Bar value={item.count} max={owaspMax} />
                <span className="small">{item.count}</span>
              </div>
            )) : <span className="muted small">{t("Nothing to show.")}</span>}
            {!!s.mobile?.length && <>
              <h3 style={{ margin: "14px 0 6px" }}>{t("OWASP Mobile Top 10")}</h3>
              {s.mobile.map((item) => (
                <div key={item.id} className="bar-row">
                  <span className="ellipsis"><strong>{item.id}</strong> {item.name || ""}</span>
                  <Bar value={item.count} max={Math.max(1, ...s.mobile.map((x) => x.count))} color="var(--sev-low)" />
                  <span className="small">{item.count}</span>
                </div>
              ))}
            </>}
            {!!s.masvs?.length && (
              <div className="row" style={{ marginTop: 10 }}>
                {s.masvs.map((item) => <Badge key={item.id} tone="outline">{item.id} · {item.count}</Badge>)}
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-head"><h3>{t("Files with the most findings")}</h3></div>
          <div className="card-body">
            {s.top_files.length ? s.top_files.map((item) => (
              <div key={item.file} className="bar-row" style={{ cursor: "pointer" }} onClick={() => open("findings", `file=${routeValue(item.file)}`)}>
                <span className="ellipsis ltr" title={item.file}><span className={`dot ${item.worst}`} /> {item.file}</span>
                <Bar value={item.count} max={filesMax} color={`var(--sev-${item.worst})`} />
                <span className="small">{item.count}</span>
              </div>
            )) : <span className="muted small">{t("Nothing to show.")}</span>}
          </div>
        </div>
      </div>

      {!!s.rules_fired?.length && (
        <div className="card">
          <div className="card-head"><h3>{t("Rules that found something")}</h3><Badge>{s.rules_fired.length}</Badge>
            {s.rules_fired.length > 8 && <Button size="sm" kind="ghost" onClick={() => setAllRules(!allRules)}>{allRules ? t("Show fewer") : t("Show all")}</Button>}</div>
          <div className="table-wrap" style={{ border: 0, borderRadius: 0 }}>
            <table className="table">
              <thead><tr><th>{t("Rule")}</th><th>{t("What it finds")}</th><th>{t("Findings")}</th><th>{t("Engines")}</th></tr></thead>
              <tbody>
                {(allRules ? s.rules_fired : s.rules_fired.slice(0, 8)).map((rule) => (
                  <tr key={rule.id} className="clickable" onClick={() => open("findings", `q=${routeValue(rule.id)}`)}>
                    <td className="nowrap"><span className={`dot ${rule.worst}`} /> <a className="ltr" onClick={(e: MouseEvent) => { e.stopPropagation(); go(`rules/${encodeURIComponent(rule.id)}`); }}>{rule.id}</a></td>
                    <td className="break">{rule.title} {rule.cwe && <span className="muted small">· {rule.cwe}</span>}</td>
                    <td>{rule.count}{rule.open !== rule.count ? <span className="tiny muted"> ({t("{0} open", rule.open)})</span> : null}</td>
                    <td className="small muted">{rule.engines.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-head"><h3>{t("Languages")}</h3></div>
          <div className="card-body">
            {languages.map(([language, count]) => (
              <div key={language} className="bar-row">
                <span>{LANGUAGE_NAMES[language] || language}</span>
                <Bar value={count} max={langMax} color="var(--sev-info)" />
                <span className="small">{count}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h3>{t("Engines")}</h3><Button size="sm" kind="ghost" onClick={() => setLog(!log)}>{log ? t("Hide the scan log") : t("Show the scan log")}</Button></div>
          <div className="card-body stack-8">
            <div className="row">{s.engines_used.map((engine) => <Badge key={engine} tone="accent">{engine}</Badge>)}</div>
            {aiNote && <div className="small"><strong>{t("AI")}:</strong> <span className="dim">{aiNote}</span></div>}
            {notes.map(([engine, note]) => <div key={engine} className="small"><strong>{engine}:</strong> <span className="dim break">{note}</span></div>)}
            {log && <pre className="block small" style={{ maxHeight: 320, direction: "inherit", textAlign: "start" }}>{(s.step_log?.length ? s.step_log.map((step) => (getLang() === "ar" && step.text_ar ? step.text_ar : step.text)) : s.steps).join("\n") || t("The log of a scan loaded from history is not kept.")}</pre>}
          </div>
        </div>
      </div>
    </div>
  );
}
