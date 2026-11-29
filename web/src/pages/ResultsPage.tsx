// One scan: a header with the grade and the counts, and one tab per view.
import { useEffect } from "react";
import { api } from "../api";
import { num, t, when } from "../i18n";
import { useApp, useLoad } from "../store";
import type { Summary } from "../types";
import { SEVERITIES } from "../types";
import { Button, Empty, ErrorBox, GradeRing, Loading, Tabs, basename } from "../ui";
import { SEVERITY_LABEL, pick } from "../i18n";
import { Overview } from "./results/Overview";
import { Findings } from "./results/Findings";
import { InventoryView } from "./results/Inventory";
import { AppView } from "./results/AppView";
import { FilesView } from "./results/FilesView";
import { RuntimeView } from "./results/RuntimeView";
import { ReportsView } from "./results/ReportsView";
import { StackChips } from "./ScanPage";

export function ResultsPage({ sid, tab, item }: { sid: string; tab: string; item?: string }) {
  const { go, setSid, meta, lang } = useApp();
  const summary = useLoad(() => (sid ? api.get<Summary>(`/api/scans/${encodeURIComponent(sid)}?lang=${lang}`) : Promise.resolve(null)), [sid, lang]);

  useEffect(() => { if (sid) setSid(sid); }, [sid, setSid]);

  if (!sid) {
    return (
      <div className="page">
        <Empty title={t("No scan open")} icon="results">
          <p>{t("Analyze a project, or open an earlier scan from History.")}</p>
          <div className="row" style={{ justifyContent: "center" }}>
            <Button kind="primary" icon="scan" onClick={() => go("scan")}>{t("New scan")}</Button>
            {meta?.features?.history !== false && <Button icon="history" onClick={() => go("history")}>{t("History")}</Button>}
          </div>
        </Empty>
      </div>
    );
  }
  if (summary.loading && !summary.data) return <div className="page"><Loading /></div>;
  if (summary.error) return <div className="page"><ErrorBox error={summary.error} onRetry={summary.reload} /></div>;
  const s = summary.data;
  if (!s) return null;

  const open = (next: string, extra = "") => go(`results/${sid}/${next}${extra ? "/" + extra : ""}`);
  const refresh = (patch: Partial<Summary>) => summary.setData({ ...s, ...patch });
  const tabs = [
    { id: "overview", label: t("Overview"), icon: "results" },
    { id: "findings", label: t("Findings"), icon: "bug", count: s.total },
    { id: "apis", label: t("APIs & keys"), icon: "key", hidden: !s.has_inventory },
    { id: "app", label: t("App"), icon: "phone", hidden: !s.is_app },
    { id: "files", label: s.file_tab === "decoded" ? t("Decoded files") : t("Files"), icon: "code" },
    { id: "runtime", label: t("Runtime"), icon: "activity", hidden: !s.is_app || meta?.features?.runtime === false },
    { id: "reports", label: t("Reports"), icon: "download" },
  ];
  const current = tabs.some((x) => x.id === tab && !x.hidden) ? tab : "overview";

  return (
    <div className="page">
      <div className="card card-pad" style={{ marginBottom: 16 }}>
        <div className="result-head">
          <GradeRing grade={s.grade} score={s.score} />
          <div className="grow" style={{ minWidth: 260 }}>
            <h1 className="ellipsis" title={s.target}>{s.target_name || basename(s.target)}</h1>
            <div className="small muted ltr ellipsis" title={s.target}>{s.target}</div>
            <div className="row small dim" style={{ marginTop: 6 }}>
              <span>{when(s.started_at)}</span>·
              <span>{t("{0} files, {1} lines", num(s.files_scanned), num(s.lines_scanned))}</span>·
              <span>{t("{0} s", num(s.duration_seconds, 1))}</span>
              {!s.saved && <><span>·</span><span>{t("not saved in history")}</span></>}
            </div>
            <div style={{ marginTop: 8 }}><StackChips detection={s} /></div>
          </div>
          <div className="sev-strip">
            {SEVERITIES.map((severity) => (
              <button key={severity} className="sev-count" onClick={() => open("findings", `sev=${severity}`)}>
                <span className={`dot ${severity}`} />
                <span><div className="n">{num(s.counts[severity] || 0)}</div><div className="l">{pick(SEVERITY_LABEL[severity])}</div></span>
              </button>
            ))}
          </div>
        </div>
      </div>
      <Tabs value={current} tabs={tabs} onChange={(id) => open(id)} />
      {current === "overview" && <Overview summary={s} open={open} />}
      {current === "findings" && <Findings sid={sid} summary={s} item={item} onScore={refresh} />}
      {current === "apis" && <InventoryView sid={sid} initialTab={item} />}
      {current === "app" && <AppView sid={sid} />}
      {current === "files" && <FilesView sid={sid} item={item} />}
      {current === "runtime" && <RuntimeView sid={sid} />}
      {current === "reports" && <ReportsView sid={sid} summary={s} />}
    </div>
  );
}
