// History: earlier scans, searchable, with the score trend of each project.
import { useState } from "react";
import { api, q } from "../api";
import { num, t, when } from "../i18n";
import { useApp, useLoad } from "../store";
import type { HistoryItem } from "../types";
import { SEVERITIES } from "../types";
import { Badge, Button, Confirm, Empty, ErrorBox, Loading, basename, useDebounced } from "../ui";
import { HistoryEndpointChecks } from "./results/Endpoints";

const LIMIT = 25;

function Trend({ target }: { target: string }) {
  const data = useLoad(() => api.get<{ points: { started_at: string; score: number }[] }>(`/api/history/scores${q({ target })}`), [target]);
  const points = data.data?.points || [];
  if (points.length < 2) return null;
  const w = 120, h = 28;
  const xs = points.map((_, i) => (i / (points.length - 1)) * w);
  const ys = points.map((p) => h - (Math.max(0, Math.min(100, p.score)) / 100) * h);
  const d = xs.map((x, i) => `${i ? "L" : "M"}${x.toFixed(1)},${ys[i].toFixed(1)}`).join(" ");
  const last = points[points.length - 1].score - points[0].score;
  return (
    <span className="row-nowrap" title={t("Score over {0} scans", points.length)}>
      <svg width={w} height={h} style={{ overflow: "visible" }}><path d={d} fill="none" stroke="var(--accent)" strokeWidth="2" /></svg>
      <span className="tiny" style={{ color: last >= 0 ? "var(--ok)" : "var(--bad)" }}>{last >= 0 ? "+" : ""}{last}</span>
    </span>
  );
}

export function HistoryPage() {
  const { go, setSid, toast } = useApp();
  const [text, setText] = useState("");
  const [offset, setOffset] = useState(0);
  const [remove, setRemove] = useState<HistoryItem | null>(null);
  const [trend, setTrend] = useState("");
  const search = useDebounced(text, 300);
  const data = useLoad(() => api.get<{ total: number; items: HistoryItem[] }>(`/api/history${q({ search, offset, limit: LIMIT })}`), [search, offset]);

  async function doRemove(item: HistoryItem) {
    setRemove(null);
    try {
      await api.del(`/api/history/${item.id}`);
      toast(t("The scan was deleted from history."), "ok");
      data.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  const items = data.data?.items || [];
  const total = data.data?.total || 0;
  return (
    <div className="page">
      <div className="page-head">
        <div className="grow"><h1>{t("History")}</h1><p>{t("Every saved scan. Open one to see its findings again; reviews you made are kept.")}</p></div>
        <input className="input" style={{ maxWidth: 320 }} placeholder={t("Search by project or path…")} value={text} onChange={(e: Event) => { setText((e.target as HTMLInputElement).value); setOffset(0); }} />
      </div>
      <HistoryEndpointChecks onFinished={data.reload} />
      <ErrorBox error={data.error} onRetry={data.reload} />
      {data.loading && !data.data ? <Loading /> : items.length ? (
        <>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>{t("Project")}</th><th>{t("When")}</th><th>{t("Grade")}</th><th>{t("Open findings")}</th><th>{t("Files")}</th><th /></tr></thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id} className="clickable" onClick={() => { setSid(item.sid); go(`results/${item.sid}`); }}>
                    <td><div style={{ fontWeight: 600 }}>{basename(item.target)}</div><div className="tiny muted ltr ellipsis" style={{ maxWidth: 380 }}>{item.target}</div>
                      {trend === item.target && <Trend target={item.target} />}</td>
                    <td className="nowrap small">{when(item.started_at)}</td>
                    <td><Badge tone={item.score >= 80 ? "ok" : item.score >= 50 ? "warn" : "bad"}>{item.grade} · {item.score}</Badge></td>
                    <td><div className="row" style={{ gap: 4 }}>{SEVERITIES.filter((s) => item.counts?.[s]).map((s) => <span key={s} className="row-nowrap small" style={{ gap: 3 }}><span className={`dot ${s}`} />{item.counts[s]}</span>)}</div></td>
                    <td className="small">{num(item.files)}</td>
                    <td onClick={(e: MouseEvent) => e.stopPropagation()} className="nowrap">
                      <Button size="sm" kind="ghost" icon="results" title={t("Score trend")} onClick={() => setTrend(trend === item.target ? "" : item.target)} />
                      <Button size="sm" kind="ghost" icon="trash" title={t("Delete")} onClick={() => setRemove(item)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="row" style={{ marginTop: 10 }}>
            <span className="small muted grow">{t("{0}–{1} of {2}", offset + 1, offset + items.length, total)}</span>
            <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>{t("Previous")}</Button>
            <Button size="sm" disabled={offset + LIMIT >= total} onClick={() => setOffset(offset + LIMIT)}>{t("Next")}</Button>
          </div>
        </>
      ) : <Empty title={search ? t("No scan matches") : t("No saved scans yet")} icon="history"><Button kind="primary" onClick={() => go("scan")}>{t("New scan")}</Button></Empty>}
      {remove && <Confirm danger title={t("Delete this scan?")} confirm={t("Delete")} onClose={() => setRemove(null)} onConfirm={() => doRemove(remove)}>
        <p>{t("The scan of {0} from {1} is removed from history. Your reviews of its findings are kept.", basename(remove.target), when(remove.started_at))}</p>
      </Confirm>}
    </div>
  );
}
