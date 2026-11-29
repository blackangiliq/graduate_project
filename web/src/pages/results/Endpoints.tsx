// Bounded anonymous API checks, with a response and an evidence scope per operation.
import { useEffect, useState } from "react";
import { api, q } from "../../api";
import { useEndpointJob } from "../../endpointJobs";
import { num, t, when } from "../../i18n";
import { useApp, useLoad } from "../../store";
import type { EndpointBatchResult, EndpointInventory, EndpointResult, EndpointSummary, EndpointTarget } from "../../types";
import { Badge, Button, CopyButton, Empty, ErrorBox, Loading, Notice, Spinner, Switch, basename } from "../../ui";
import { CheckCounts } from "./KeysTable";

const LIMITS = { row_limit: 10, byte_limit: 32768 };
const ENDPOINT_BUDGETS = [40, 100, 200];
const STATUS: Record<string, string> = {
  reachable_json: "JSON response returned", public_metadata: "Public metadata only", auth_required: "Anonymous request denied",
  empty: "Empty response", missing: "Not found", inconclusive: "Inconclusive", skipped: "Not attempted", untested: "Not tested yet",
};
const ORIGINS: Record<string, string> = { observed: "Observed in the app", derived: "Derived from observed addresses", guessed: "Common path (guessed)" };
const SUMMARY: [keyof EndpointSummary, string][] = [
  ["planned", "Targets planned"], ["attempted", "Endpoints attempted"], ["http_requests", "HTTP request attempts"], ["succeeded", "Data or metadata responses"],
  ["auth_required", "Anonymous requests denied"], ["empty", "Empty responses"], ["missing", "Not found"],
  ["inconclusive", "Inconclusive"], ["skipped", "Not attempted"],
];

export function EndpointCounts({ summary }: { summary?: EndpointSummary }) {
  if (!summary) return null;
  return <div className="endpoint-counts">
    {SUMMARY.map(([name, label]) => <div key={name} className="card stat"><div className="n">{num(summary[name] || 0)}</div><div className="l">{t(label)}</div></div>)}
  </div>;
}

function JobProgress({ runner }: { runner: ReturnType<typeof useEndpointJob> }) {
  const { run } = runner;
  if (runner.restoring) return <div className="row small dim"><Spinner />{t("Checking for an active run…")}</div>;
  if (!run) return null;
  const running = run.state === "running";
  return <div className="card card-pad stack-8" aria-live="polite">
    <div className="row">
      <strong className="grow">{runner.cancelling ? t("Stopping after the current request…") : run.interrupted ? t("Tracking interrupted") : running ? t("Checking APIs sequentially…") : run.state === "done" ? t("API checks completed") : run.state === "cancelled" ? t("Stopped; completed results are saved") : t("The API check run failed")}</strong>
      {run.interrupted && <Button size="sm" icon="refresh" onClick={runner.resume}>{t("Resume tracking")}</Button>}
      {(running || run.interrupted) && run.job && <Button size="sm" icon="stop" busy={runner.cancelling} onClick={runner.cancel}>{t("Stop")}</Button>}
    </div>
    <div className="progress"><div style={{ width: `${Math.round(run.progress * 100)}%` }} /></div>
    {run.message && <div className="small break ltr">{run.message}</div>}
    <ErrorBox error={run.state === "cancelled" ? "" : run.error} />
    {!!run.events.length && <details><summary className="small dim">{t("Recent request log")}</summary>
      <ol className="small endpoint-log">{run.events.map((event, index) => <li key={`${event.i}-${index}`} className="break ltr">{event.text}</li>)}</ol>
    </details>}
  </div>;
}

function RunScope({ enumerate, setEnumerate, readContent, setReadContent, maxTargets, setMaxTargets, disabled }: {
  enumerate: boolean; setEnumerate: (value: boolean) => void; readContent: boolean; setReadContent: (value: boolean) => void; disabled: boolean;
  maxTargets: number; setMaxTargets: (value: number) => void;
}) {
  return <div className="stack-8 small">
    <div className="row">
      <Switch checked={enumerate} onChange={setEnumerate} disabled={disabled} label={t("Include common API and Firebase paths (guessed)")} />
      <Switch checked={readContent} onChange={setReadContent} disabled={disabled} label={t("Read bounded response content")} />
      <label className="row small">{t("Endpoint budget per app")}
        <select className="select" style={{ width: 90 }} value={maxTargets} disabled={disabled}
          onChange={(event: Event) => setMaxTargets(Number((event.target as HTMLSelectElement).value))}>
          {ENDPOINT_BUDGETS.map((budget) => <option key={budget} value={budget}>{num(budget)}</option>)}
        </select>
      </label>
    </div>
    <p className="dim">{t("Sequential anonymous GET requests: up to {0} endpoints per app and {1} KiB per response. Firebase reads request at most {2} records; other APIs can return more within the byte cap. One control request per responding origin may be added. No forms or write operations.", maxTargets, LIMITS.byte_limit / 1024, LIMITS.row_limit)}</p>
  </div>;
}

export function EndpointCoverage({ coverage }: { coverage?: EndpointInventory["coverage"] }) {
  if (!coverage) return null;
  return <div className="card card-pad stack-8">
    <strong>{t("Coverage of this plan")}</strong>
    <div className="row">
      <Badge tone="outline">{t("Extracted candidates")}: {num(coverage.total)}</Badge>
      <Badge tone="info">{t("Eligible in this plan")}: {num(coverage.eligible)}</Badge>
      <Badge tone="outline">{t("Excluded from this plan")}: {num(coverage.skipped)}</Badge>
      <Badge tone={coverage.budget_excluded ? "warn" : "outline"}>{t("Excluded by endpoint budget")}: {num(coverage.budget_excluded)}</Badge>
    </div>
    {coverage.firebase?.truncated && <Notice tone="warn">{t("Firebase discovery retained {0} of {1} candidates; {2} were excluded by its separate {3}-candidate limit.", coverage.firebase.retained, coverage.firebase.total, coverage.firebase.excluded_count, coverage.firebase.limit)}</Notice>}
    {!!Object.keys(coverage.inventory_truncated || {}).length && <details>
      <summary className="small">{t("Inventory extraction limits")}</summary>
      <pre className="block tiny ltr">{JSON.stringify(coverage.inventory_truncated, null, 2)}</pre>
    </details>}
    <p className="small dim">{t("Excluded targets remain listed with their reason. Increasing the request budget does not remove discovery limits or make an excluded operation eligible.")}</p>
  </div>;
}

export function EndpointRows({ targets, results, filter = "" }: { targets: EndpointTarget[]; results: EndpointResult[]; filter?: string }) {
  const rows = new Map<string, EndpointTarget & { result?: EndpointResult }>();
  for (const target of targets) rows.set(target.id, { ...target });
  for (const result of results) rows.set(result.id, { ...rows.get(result.id), ...result, result });
  const needle = filter.trim().toLowerCase();
  const shown = [...rows.values()].filter((row) => !needle || `${row.url} ${row.source} ${row.result?.response_text || ""}`.toLowerCase().includes(needle));
  if (!shown.length) return <Empty title={t("No API targets to show")} icon="globe" />;
  const groups = ["observed", "derived", "guessed", "other"];
  return <div className="stack-16">
    {groups.map((origin) => {
      const entries = shown.filter((row) => (ORIGINS[row.provenance] ? row.provenance : "other") === origin);
      if (!entries.length) return null;
      return <section key={origin} className="stack-8">
        <div className="row"><h3>{t(ORIGINS[origin] || "Other saved targets")}</h3><Badge>{num(entries.length)}</Badge></div>
        {entries.map((row) => {
          const result = row.result;
          const status = result?.status || (row.skip_reason ? "skipped" : "untested");
          return <details key={row.id} className="card endpoint-result">
            <summary className="endpoint-summary">
              <div className="stack-8" style={{ minWidth: 0 }}>
                <div className="row"><Badge tone="outline">{row.method || "GET"}</Badge><Badge tone={origin === "guessed" ? "warn" : "info"}>{t(ORIGINS[origin] || "Other saved targets")}</Badge><span className="tiny muted">{row.kind}</span></div>
                <code className="ltr break endpoint-url">{row.url}</code>
                <div className="row small">
                  <Badge tone={status === "auth_required" || status === "inconclusive" ? "warn" : status === "reachable_json" || status === "public_metadata" ? "info" : ""}>{t(STATUS[status] || status)}</Badge>
                  {result?.http_status != null && <span>HTTP {result.http_status}</span>}
                  {result?.http_requests != null && <span>{t("{0} HTTP attempts", num(result.http_requests))}</span>}
                  {result && <span>{result.record_count == null ? t("Record count unavailable") : t("{0} records returned", num(result.record_count))}</span>}
                  {result?.child_keys_returned != null && <span>{t("{0} child names returned", num(result.child_keys_returned))}</span>}
                  {result?.objects_returned != null && <span>{t("{0} object entries returned", num(result.objects_returned))}</span>}
                  {result?.truncated && <Badge tone="warn">{t("Response limited")}</Badge>}
                  {result?.limit_reached && <Badge tone="warn">{t("Record limit reached")}</Badge>}
                  {result?.risk && <span>{t("Estimated risk")}: <strong>{num(result.risk.score, 1)}/10</strong> · {result.risk.level}</span>}
                </div>
              </div>
              <span className="small endpoint-expand">{t("Details and response")}</span>
            </summary>
            <div className="card-body stack-12">
              <dl className="kv small">
                <dt>{t("Target source")}</dt><dd className="break">{row.source || "—"}</dd>
                {result?.request_url && result.request_url !== row.url && <><dt>{t("Actual request URL")}</dt><dd className="ltr break mono">{result.request_url}</dd></>}
                {result?.checked_at && <><dt>{t("When")}</dt><dd>{when(result.checked_at)}</dd></>}
                {result?.scope && <><dt>{t("Evidence scope")}</dt><dd className="break">{result.scope}</dd></>}
                {result?.content_type && <><dt>{t("Content type")}</dt><dd className="ltr break">{result.content_type}</dd></>}
                {result?.count_scope && <><dt>{t("Counting scope")}</dt><dd className="break">{result.count_scope}</dd></>}
                {result?.baseline && <><dt>{t("Nonexistent-path control")}</dt><dd className="ltr break"><code>{result.baseline.url}</code> · HTTP {result.baseline.http_status ?? "—"}</dd></>}
                {result?.baseline_reused && <><dt>{t("Nonexistent-path control")}</dt><dd>{t("Compared with the saved control response from this run.")}</dd></>}
              </dl>
              {(result?.reason || row.skip_reason) && <Notice tone={status === "skipped" ? "" : "info"}>{result?.reason || row.skip_reason}</Notice>}
              {result?.risk?.reason && <p className="small break"><strong>{t("Risk explanation")}: </strong>{result.risk.reason}</p>}
              {result && <>
                <div className="row small"><strong className="grow">{t("Bounded response")}</strong><span>{t("{0} bytes read", num(result.bytes_read))}</span>{result.response_text && <CopyButton text={result.response_text} label={t("Copy response")} />}</div>
                {result.response_text ? <pre className="endpoint-response ltr">{result.response_text}</pre> : <p className="small dim">{t("No response body retained for this check.")}</p>}
                <p className="tiny dim">{t("Returned records describe only this bounded response, not the total size of a database. A JSON response or public metadata alone is not proof of a breach.")}</p>
              </>}
            </div>
          </details>;
        })}
      </section>;
    })}
  </div>;
}

export function EndpointsView({ sid }: { sid: string }) {
  const { meta } = useApp();
  const [enumerate, setEnumerate] = useState(true);
  const [readContent, setReadContent] = useState(true);
  const [maxTargets, setMaxTargets] = useState(200);
  const [filter, setFilter] = useState("");
  const data = useLoad(() => api.get<EndpointInventory>(`/api/scans/${sid}/endpoints${q({ enumerate_paths: enumerate ? 1 : 0, max_targets: maxTargets })}`), [sid, enumerate, maxTargets]);
  const runner = useEndpointJob(`endpoints:${sid}`, data.reload);
  const enabled = !meta?.hosted;

  useEffect(() => {
    const job = data.data?.active_jobs?.[0];
    if (job && !runner.restoring && !runner.run) runner.attach(job);
  }, [data.data?.active_jobs?.[0], runner.restoring]);

  return <div className="stack-16">
    <div className="card card-pad stack-12">
      <div className="row"><div className="grow"><h3>{t("Anonymous API checks")}</h3><p className="small dim">{t("Observed addresses, relative paths joined to observed bases, and optional common-path guesses are kept separate.")}</p></div>
        <Button kind="primary" icon="globe" disabled={!enabled || runner.busy || data.loading || !data.data?.targets.length} onClick={() => runner.launch(`/api/scans/${sid}/endpoints/test`, { authorized: true, enumerate_paths: enumerate, read_content: readContent, ...LIMITS, max_targets: maxTargets })}>{t("Test all APIs sequentially")}</Button>
      </div>
      <RunScope enumerate={enumerate} setEnumerate={setEnumerate} readContent={readContent} setReadContent={setReadContent} maxTargets={maxTargets} setMaxTargets={setMaxTargets} disabled={runner.busy} />
      {data.data?.dictionary?.length ? <details><summary className="small">{t("Common-path dictionary")}</summary><div className="row" style={{ marginTop: 8 }}>{data.data.dictionary.map((path) => <code className="badge outline" key={path}>{path}</code>)}</div></details> : null}
      {!enabled && <Notice>{t("Live API checks are off on this server.")}</Notice>}
      {(data.data?.notes || []).map((note, index) => <p className="small dim break" key={index}>{note}</p>)}
    </div>
    <JobProgress runner={runner} />
    <ErrorBox error={data.error} onRetry={data.reload} />
    {data.loading && !data.data ? <Loading /> : data.data && <>
      <EndpointCoverage coverage={data.data.coverage} />
      <div className="row"><strong className="grow">{t("Latest saved API results")}</strong><Button size="sm" icon="refresh" onClick={data.reload}>{t("Refresh saved results")}</Button></div>
      <EndpointCounts summary={data.data.summary} />
      <p className="small dim">{t("Completed responses are saved after each request. Stopping a run keeps its completed results; refreshing does not send new requests to the app.")}</p>
      <input className="input" style={{ maxWidth: 420 }} placeholder={t("Filter URLs, sources or response text…")} value={filter} onChange={(event: Event) => setFilter((event.target as HTMLInputElement).value)} />
      <EndpointRows targets={data.data.targets} results={data.data.results} filter={filter} />
    </>}
  </div>;
}

interface HistoryOptions { enumerate: boolean; readContent: boolean; includeKeys: boolean; maxTargets: number }
const HISTORY_OPTIONS = "sca.endpointHistoryOptions";
function readHistoryOptions(): HistoryOptions {
  const defaults = { enumerate: true, readContent: true, includeKeys: true, maxTargets: 200 };
  try {
    const saved = JSON.parse(sessionStorage.getItem(HISTORY_OPTIONS) || "null");
    if (!saved || typeof saved !== "object") return defaults;
    return {
      enumerate: typeof saved.enumerate === "boolean" ? saved.enumerate : defaults.enumerate,
      readContent: typeof saved.readContent === "boolean" ? saved.readContent : defaults.readContent,
      includeKeys: typeof saved.includeKeys === "boolean" ? saved.includeKeys : defaults.includeKeys,
      maxTargets: ENDPOINT_BUDGETS.includes(saved.maxTargets) ? saved.maxTargets : defaults.maxTargets,
    };
  } catch { return defaults; }
}

function ReusedChecks({ keys, endpoints }: { keys?: number; endpoints?: number }) {
  if (keys === undefined && endpoints === undefined) return null;
  return <p className="small dim">{t("Reused {0} completed key checks and {1} completed endpoint checks; no requests were repeated for them.", keys || 0, endpoints || 0)}</p>;
}

export function HistoryEndpointChecks({ onFinished }: { onFinished: () => void }) {
  const { meta, go, setSid } = useApp();
  const [savedOptions] = useState(readHistoryOptions);
  const [enumerate, setEnumerate] = useState(savedOptions.enumerate);
  const [readContent, setReadContent] = useState(savedOptions.readContent);
  const [includeKeys, setIncludeKeys] = useState(savedOptions.includeKeys);
  const [maxTargets, setMaxTargets] = useState(savedOptions.maxTargets);
  const runner = useEndpointJob("endpoints:history", onFinished);
  useEffect(() => {
    try { sessionStorage.setItem(HISTORY_OPTIONS, JSON.stringify({ enumerate, readContent, includeKeys, maxTargets })); }
    catch { /* The visible choices still work when browser storage is blocked. */ }
  }, [enumerate, readContent, includeKeys, maxTargets]);
  if (meta?.hosted) return null;
  const batchResult = runner.run?.result as EndpointBatchResult | null | undefined;
  const apps = batchResult?.apps || [];
  const summary = batchResult?.summary;
  const keySummary = batchResult?.key_summary;
  const newKeySummary = batchResult?.new_key_summary;
  const requestsThisRun = batchResult?.requests_this_run;
  const interrupted = runner.run?.state === "failed" || runner.run?.state === "cancelled";
  const launch = (resume: boolean) => runner.launch("/api/endpoints/test-history", {
    authorized: true, enumerate_paths: enumerate, read_content: readContent, include_keys: includeKeys,
    ...LIMITS, max_targets: maxTargets, resume,
  });
  return <div className="card card-pad stack-12" style={{ marginBottom: 18 }}>
    <div className="row"><div className="grow"><h3>{t("Check previous apps sequentially")}</h3><p className="small dim">{t("Uses the latest saved scan of each distinct app. Each app keeps its own API responses and results.")}</p></div>
      <Button kind={interrupted ? "" : "primary"} icon="globe" disabled={runner.busy} onClick={() => launch(false)}>{t("Test APIs in previous apps")}</Button>
      <Button kind={interrupted ? "primary" : ""} icon="play" disabled={runner.busy} onClick={() => launch(true)}>{t("Resume remaining checks")}</Button>
    </div>
    <p className="small dim">{t("Resume remaining checks reuses saved completed results with matching response limits, and continues unfinished checks. It also works after restarting the server. The regular test button starts a fresh run.")}</p>
    <RunScope enumerate={enumerate} setEnumerate={setEnumerate} readContent={readContent} setReadContent={setReadContent} maxTargets={maxTargets} setMaxTargets={setMaxTargets} disabled={runner.busy} />
    <Switch checked={includeKeys} onChange={setIncludeKeys} disabled={runner.busy} label={t("Also run the separate provider key checks")} />
    <JobProgress runner={runner} />
    {typeof requestsThisRun === "number" && <div className="card card-pad stack-8">
      <div className="row"><strong>{t("Requests in this run")}: {num(requestsThisRun)}</strong><span className="small dim">{t("HTTP request attempts")}</span></div>
      {batchResult?.request_counts_incomplete && <Notice tone="warn">{t("Request counts are incomplete: a key checker failed before retaining an exact count. The displayed totals include only known request attempts.")}</Notice>}
      {newKeySummary && <><strong>{t("Key checks in this run")}</strong><CheckCounts counts={newKeySummary} /></>}
    </div>}
    {summary && <strong>{t("Included API results (saved and new)")}</strong>}
    <EndpointCounts summary={summary} />
    <ReusedChecks keys={batchResult?.reused_keys} endpoints={batchResult?.reused_endpoints} />
    {keySummary && <div className="stack-8"><strong>{t("Separate key-check results")}</strong><CheckCounts counts={keySummary} /></div>}
    {!!apps.length && <div className="stack-8">{apps.map((app) => <div key={app.sid} className="card card-pad stack-8">
      <div className="row"><strong className="grow break">{basename(app.target)}</strong><Badge tone={app.complete ? "info" : "warn"}>{app.complete ? t("Complete") : t("Partial results")}</Badge><Button size="sm" onClick={() => { setSid(app.sid); go(`results/${app.sid}/apis/checks`); }}>{t("Open saved API results")}</Button></div>
      <EndpointCounts summary={app.summary} />
      <ReusedChecks keys={app.reused_keys} endpoints={app.reused_endpoints} />
      {app.key_summary && <CheckCounts counts={app.key_summary} />}
    </div>)}</div>}
  </div>;
}
