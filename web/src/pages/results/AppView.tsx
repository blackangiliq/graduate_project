// The facts of an Android/Flutter app: identity, permissions, components, signing ...
import { useState } from "react";
import { api } from "../../api";
import { getLang, pick, t } from "../../i18n";
import { useLoad } from "../../store";
import type { AppFacts } from "../../types";
import { Badge, Button, Empty, ErrorBox, Loading } from "../../ui";

const TONE: Record<string, string> = { ok: "ok", warn: "warn", bad: "bad", danger: "bad", info: "info" };

export function AppView({ sid }: { sid: string }) {
  const data = useLoad(() => api.get<AppFacts>(`/api/scans/${sid}/app`), [sid]);
  const [raw, setRaw] = useState(false);
  if (data.loading && !data.data) return <Loading />;
  if (data.error) return <ErrorBox error={data.error} onRetry={data.reload} />;
  const app = data.data;
  if (!app?.present) return <Empty title={t("No app facts")} icon="phone"><p>{t("This scan is not of an Android or Flutter app.")}</p></Empty>;
  return (
    <div className="stack-16">
      <div className="grid-2" style={{ alignItems: "start" }}>
        {app.sections.map((section) => (
          <div key={section.id} className="card">
            <div className="card-head"><h3>{pick(section.title)}</h3></div>
            <div className="card-body">
              <dl className="kv">
                {section.rows.map((row, index) => (
                  <div key={index} style={{ display: "contents" }}>
                    <dt>{pick(row.label)}</dt>
                    <dd className="break">
                      {(() => {
                        const value = getLang() === "ar" && row.value_ar ? row.value_ar : row.value;
                        if (/^\s*[{[]/.test(value) && value.length > 60) {     // a structured value: folded
                          let pretty = value;
                          try { pretty = JSON.stringify(JSON.parse(value), null, 2); } catch { /* keep the text */ }
                          return <details><summary className="small dim" style={{ cursor: "pointer" }}>{t("Details")}</summary><pre className="block tiny" style={{ maxHeight: 220 }}>{pretty}</pre></details>;
                        }
                        return row.level && row.level !== "info" ? <Badge tone={TONE[row.level] || ""}>{value}</Badge> : <span className={/^[\w.:/-]+$/.test(value) ? "ltr" : ""}>{value}</span>;
                      })()}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        ))}
      </div>
      <Button size="sm" kind="ghost" onClick={() => setRaw(!raw)}>{raw ? t("Hide the raw data") : t("Show the raw data")}</Button>
      {raw && <pre className="block small" style={{ maxHeight: 520 }}>{JSON.stringify(app.facts, null, 2)}</pre>}
    </div>
  );
}
