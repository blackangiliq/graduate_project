// APIs and keys: every address, call and key the scan found, where it is, and one button
// that tests the keys against their services (with the user's consent).
import { useEffect, useMemo, useState } from "react";
import { api, download, saveText } from "../../api";
import { useEndpointJob } from "../../endpointJobs";
import { Icon } from "../../icons";
import { getLang, num, t, when } from "../../i18n";
import { useApp, useLoad } from "../../store";
import type { Inventory, KeyService, KeyTestJobResult } from "../../types";
import { Badge, Button, Confirm, CopyButton, Empty, ErrorBox, Loading, Notice, Spinner, Switch, Tabs, routeValue } from "../../ui";
import { CheckCounts, DangerCell, KeysTable, ProbeTable } from "./KeysTable";
import type { BackendResource } from "../../types";
import { EndpointsView } from "./Endpoints";

type Row = Record<string, unknown>;
const str = (v: unknown) => (v === undefined || v === null ? "" : String(v));
const LEVEL_TONE: Record<string, string> = { danger: "bad", critical: "bad", high: "bad", warning: "warn", warn: "warn", medium: "warn", info: "info", low: "info" };

function Locations({ sid, items }: { sid: string; items: unknown }) {
  const { go } = useApp();
  const list = (Array.isArray(items) ? items : []) as { file: string; line: number }[];
  if (!list.length) return null;
  return (
    <div className="col" style={{ gap: 2 }}>
      {list.slice(0, 4).map((place) => (
        <a key={`${place.file}:${place.line}`} className="small ltr ellipsis" style={{ cursor: "pointer" }}
          onClick={() => go(`results/${sid}/files/path=${routeValue(place.file)}&line=${place.line}`)}>
          {place.file}:{place.line}
        </a>
      ))}
      {list.length > 4 && <span className="tiny muted">{t("+{0} more", list.length - 4)}</span>}
    </div>
  );
}


export function InventoryView({ sid, initialTab }: { sid: string; initialTab?: string }) {
  return <InventoryContent key={sid} sid={sid} initialTab={initialTab} />;
}

function InventoryContent({ sid, initialTab }: { sid: string; initialTab?: string }) {
  const { meta, toast } = useApp();
  const data = useLoad(() => api.get<Inventory>(`/api/scans/${sid}/inventory`), [sid]);
  const services = useLoad(() => api.get<{ catalog: KeyService[] }>("/api/key-check/services"), []);
  const [tab, setTab] = useState(initialTab === "checks" ? "checks" : "keys");
  const [ask, setAsk] = useState<string[] | null | undefined>(undefined);
  const runner = useEndpointJob(`keys:${sid}`, data.reload);
  const testing = runner.busy;
  const runResult = runner.run?.result as KeyTestJobResult | null | undefined;
  const tested = runResult?.keys || [];
  const firebase = runResult?.firebase || null;
  const lastCounts = runResult?.counts;
  const [text, setText] = useState("");
  const [allAlerts, setAllAlerts] = useState(false);
  const keyChecks = meta?.features?.key_checks !== false && data.data?.key_checks !== false;
  useEffect(() => { setTab(initialTab === "checks" ? "checks" : "keys"); }, [sid, initialTab]);
  useEffect(() => {
    const job = data.data?.active_key_jobs?.[0];
    if (job && !runner.restoring && !runner.run) runner.attach(job);
  }, [data.data?.active_key_jobs?.[0], runner.restoring]);

  const inv = data.data;
  const keys = useMemo(() => (inv?.keys || []).map((key) => {
    const result = tested.find((item) => item.ref && key.ref ? item.ref === key.ref : item.id === key.id);
    if (!result || (key.check?.checked_at && result.checked_at && key.check.checked_at > result.checked_at)) return key;
    return { ...key, check: result, assessment: result.assessment || key.assessment };
  }), [inv, runResult]);
  const eligible = keys.filter((k) => !k.dismissed);
  const dangerous = keys.filter((k) => k.assessment && (k.assessment.level === "critical" || k.assessment.level === "high"));
  const accepted = keys.filter((k) => k.check?.probes?.some((probe) => probe.outcome === "succeeded") || k.check?.status === "valid" || k.check?.status === "public_only");
  const checked = keys.filter((k) => k.check);
  const lastCheck = checked.map((k) => k.check!.checked_at || "").sort().pop();
  const filter = (rows: Row[]) => {
    const needle = text.trim().toLowerCase();
    return needle ? rows.filter((row) => JSON.stringify(row).toLowerCase().includes(needle)) : rows;
  };
  const endpoints = useMemo(() => filter((inv?.endpoints || []) as Row[]), [inv, text]);
  const visibleKeys = useMemo(() => keys.filter((key) => JSON.stringify(key).toLowerCase().includes(text.trim().toLowerCase())), [keys, text]);
  const hosts = useMemo(() => filter((inv?.hosts || []) as Row[]), [inv, text]);
  const calls = useMemo(() => filter(((inv?.calls as Row[]) || [])), [inv, text]);
  const config = useMemo(() => filter(((inv?.config as Row[]) || [])), [inv, text]);
  const alerts = ((inv?.alerts as Row[]) || []);
  const resources = (inv?.resources || []);
  const summary = (inv?.summary || {}) as Record<string, unknown>;

  async function testSelected() {
    if (testing || ask === undefined) return;
    const selected = ask;
    setAsk(undefined);
    setTab("keys");
    setText("");
    await runner.launch(`/api/scans/${sid}/keys/test`, {
      authorized: true, keys: selected, firebase: selected === null,
      read_content: false, page_limit: 1, object_limit: 1,
    });
  }

  if (data.loading && !data.data) return <Loading />;
  if (data.error) return <ErrorBox error={data.error} onRetry={data.reload} />;
  if (!inv) return null;

  return (
    <div className="stack-16">
      <div className="grid-4">
        <div className="card stat"><div className="n">{num(keys.length)}</div><div className="l">{t("Keys and secrets")}</div></div>
        <div className="card stat"><div className="n" style={{ color: dangerous.length ? "var(--bad)" : undefined }}>{num(dangerous.length)}</div><div className="l">{t("Dangerous keys (high or critical)")}</div></div>
        <div className="card stat"><div className="n">{num(accepted.length)}</div><div className="l">{t("Keys with an accepted operation")}</div><div className="tiny muted">{t("{0} keys assessed", checked.length)}</div></div>
        <div className="card stat"><div className="n">{num(Number(summary.endpoints ?? endpoints.length))}</div><div className="l">{t("Addresses (URLs)")}</div></div>
      </div>

      {tab !== "checks" && inv.check_summary && <div className="card card-pad stack-8">
        <strong>{t("Latest saved service checks")}</strong>
        <CheckCounts counts={inv.check_summary} />
        <p className="small dim">{t("Counts cover the latest saved checks of each key and resource, not a lifetime total. They count individual service operations; skipped checks are not attempted. A denied or inconclusive request does not establish that a key is safe.")}</p>
      </div>}

      {tab !== "checks" && !!alerts.length && (
        <div className="card">
          <div className="card-head"><h3>{t("Warnings")}</h3><Badge>{alerts.length}</Badge>
            {alerts.length > 4 && <Button size="sm" kind="ghost" onClick={() => setAllAlerts(!allAlerts)}>{allAlerts ? t("Show fewer") : t("Show all")}</Button>}</div>
          <div className="card-body col" style={{ gap: 6 }}>
            {(allAlerts ? alerts : alerts.slice(0, 4)).map((alert, index) => {
              const tone = LEVEL_TONE[str(alert.level)] || "info";
              return (
                <div key={index} className="row-nowrap small" style={{ alignItems: "flex-start" }}>
                  <span className="dot" style={{ marginTop: 6, background: `var(--${tone === "bad" ? "bad" : tone === "warn" ? "warn" : "link"})` }} />
                  <span className="grow break">{str(getLang() === "ar" && alert.text_ar ? alert.text_ar : alert.text)}</span>
                  {alert.file ? <Locations sid={sid} items={[{ file: str(alert.file), line: Number(alert.line) }]} /> : null}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {tab !== "checks" && <div className="card">
        <div className="card-head">
          <h3>{t("Test the keys")}</h3>
          {testing ? <span className="row small dim"><Spinner />{runner.restoring ? t("Checking for an active run…") : runner.run?.message || t("Starting…")}</span> : (
            <Button kind="primary" icon="key" disabled={!keyChecks || !eligible.length} onClick={() => setAsk(null)}>
              {t("Assess all {0} keys", eligible.length)}
            </Button>
          )}
          {!!tested.length && <Button size="sm" icon="download" onClick={() => saveText(JSON.stringify({ keys: tested.map(({ masked: _masked, ...result }) => ({ ...result, value: keys.find((key) => key.id === result.id)?.value ?? result.value })), firebase, counts: lastCounts }, null, 2), "key-tests.json")}>{t("Save")}</Button>}
          <Button size="sm" kind="ghost" icon="download" title={t("Download the inventory")} onClick={() => download(`/api/scans/${sid}/inventory/download`, "api-inventory.json").catch((e: Error) => toast(e.message, "bad"))} />
        </div>
        <div className="card-body small dim stack-8">
          <div>{keyChecks
            ? t("Each supported service operation gets its own HTTP status, outcome and explanation. Google keys can be checked against several services; passwords, private keys and unsupported credentials receive a reason when no live check is available. Bulk checks also inspect discovered Firebase resources, with one page, one object and no object-content download.")
            : t("Live key tests are off on this server.")}</div>
          {lastCheck && <div>{t("Last test: {0}", when(lastCheck))}</div>}
          {lastCounts && <><strong>{t("Most recent check run")}</strong><CheckCounts counts={lastCounts} /></>}
          <p>{t("Each completed key result appears directly below its key, with the service, HTTP status and explanation. Completed results remain available after refreshing.")}</p>
          {runner.run && <div className="stack-8" aria-live="polite">
            <div className="progress"><div style={{ width: `${Math.round(runner.run.progress * 100)}%` }} /></div>
            <div className="row">
              <strong className="grow">{runner.run.interrupted ? t("Tracking interrupted") : runner.run.state === "running" ? t("Checking keys…") : runner.run.state === "done" ? t("Key checks completed") : runner.run.state === "cancelled" ? t("Stopped; completed results are saved") : t("The key test stopped.")}</strong>
              {runner.run.interrupted && <Button size="sm" icon="refresh" onClick={runner.resume}>{t("Resume tracking")}</Button>}
              {(runner.run.state === "running" || runner.run.interrupted) && runner.run.job && <Button size="sm" icon="stop" busy={runner.cancelling} onClick={runner.cancel}>{t("Stop")}</Button>}
            </div>
            <ErrorBox error={runner.run.state === "cancelled" ? "" : runner.run.error} />
          </div>}
        </div>
      </div>}

      {tab !== "checks" && <details className="card card-pad">
        <summary style={{ cursor: "pointer" }}>{t("Supported services and operations")} {services.data?.catalog && <Badge>{services.data.catalog.length}</Badge>}</summary>
        <div className="stack-8" style={{ marginTop: 12 }}>
          <ErrorBox error={services.error} onRetry={services.reload} />
          {services.loading && <Spinner />}
          {services.data?.catalog?.map((service) => <div key={service.id} className="card card-pad small">
            <div className="row"><strong>{service.name}</strong><Badge tone="outline">{service.category}</Badge><Badge tone={service.live_testable ? "info" : ""}>{service.live_testable ? t("Live checks available") : t("Assessment only")}</Badge></div>
            {(service.operations || []).map((operation, index) => <div key={index} style={{ marginTop: 5 }}><span>{operation.name}</span><code className="ltr tiny break" style={{ display: "block", overflowWrap: "anywhere" }}>{operation.endpoint}</code></div>)}
            {!service.live_testable && service.no_check?.[0] && <p className="small dim">{getLang() === "ar" ? service.no_check[1] || service.no_check[0] : service.no_check[0]}</p>}
            {service.docs && <a className="small" href={service.docs} target="_blank" rel="noreferrer noopener">{t("Provider documentation")}</a>}
          </div>)}
        </div>
      </details>}

      {tab !== "checks" && <div className="row">
        <input className="input" style={{ maxWidth: 320 }} placeholder={t("Filter…")} value={text} onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
      </div>}
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "keys", label: t("Keys"), count: keys.length },
        { id: "checks", label: t("API checks"), icon: "globe" },
        { id: "endpoints", label: t("Addresses"), count: endpoints.length },
        { id: "hosts", label: t("Servers"), count: hosts.length },
        { id: "calls", label: t("Network calls"), count: calls.length, hidden: !calls.length },
        { id: "config", label: t("Configuration"), count: config.length, hidden: !config.length },
        { id: "firebase", label: "Firebase", hidden: !firebase && !((inv.firebase as Row | undefined)?.targets as unknown[] | undefined)?.length && !Object.keys(((inv.firebase as Row | undefined)?.project as Row | undefined) || {}).length },
      ]} />

      {tab === "checks" && <EndpointsView key={sid} sid={sid} />}

      {tab === "keys" && (<>
        {keys.length
          ? <KeysTable keys={visibleKeys} enabled={keyChecks} busy={testing} onTest={(key) => setAsk([key.id])} locations={(items) => <Locations sid={sid} items={items} />} />
          : <Empty title={t("No keys found")} icon="key" />}
        {!!resources.length && <ResourceTable sid={sid} resources={resources} enabled={keyChecks} onTested={() => data.reload()} />}
      </>)}

      {tab === "endpoints" && (endpoints.length ? (
        <div className="table-wrap" style={{ maxHeight: 560 }}>
          <table className="table">
            <thead><tr><th>{t("Address")}</th><th>{t("Service")}</th><th>{t("Uses")}</th><th>{t("Where")}</th></tr></thead>
            <tbody>
              {endpoints.map((row, index) => (
                <tr key={index}>
                  <td className="ltr break" style={{ maxWidth: 420 }}>
                    {row.cleartext ? <Badge tone="bad">http</Badge> : null} <span className="mono">{str(row.url || row.target)}</span>
                    {Array.isArray(row.alerts) && row.alerts.length ? <div className="row" style={{ gap: 4, marginTop: 3 }}>{(row.alerts as string[]).map((a) => <Badge key={a} tone="warn">{a}</Badge>)}</div> : null}
                  </td>
                  <td>{str(row.service) || <span className="muted">{str(row.category)}</span>}</td>
                  <td>{str(row.count)}</td>
                  <td><Locations sid={sid} items={row.locations} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <Empty title={t("No addresses found")} icon="globe" />)}

      {tab === "hosts" && (
        <div className="table-wrap" style={{ maxHeight: 560 }}>
          <table className="table">
            <thead><tr><th>{t("Host")}</th><th>{t("Service")}</th><th>{t("Kind")}</th><th>{t("Addresses")}</th></tr></thead>
            <tbody>
              {hosts.map((row, index) => (
                <tr key={index}>
                  <td className="ltr mono">{str(row.host)} {row.cleartext ? <Badge tone="bad">http</Badge> : null}</td>
                  <td>{str(row.service)}</td><td>{str(row.category)}</td><td>{str(row.endpoints)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "calls" && (
        <div className="table-wrap" style={{ maxHeight: 560 }}>
          <table className="table">
            <thead><tr><th>{t("Method")}</th><th>{t("Target")}</th><th>{t("Kind")}</th><th>{t("Where")}</th></tr></thead>
            <tbody>
              {calls.map((row, index) => (
                <tr key={index}>
                  <td><Badge tone="outline">{str(row.method)}</Badge></td>
                  <td className="ltr mono break" style={{ maxWidth: 420 }}>{str(row.target)}</td>
                  <td>{str(row.kind)}</td>
                  <td><Locations sid={sid} items={[{ file: str(row.file), line: Number(row.line) }]} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "config" && (
        <div className="table-wrap" style={{ maxHeight: 560 }}>
          <table className="table">
            <thead><tr><th>{t("Setting")}</th><th>{t("Service")}</th><th>{t("Value")}</th><th>{t("Where")}</th></tr></thead>
            <tbody>
              {config.map((row, index) => (
                <tr key={index}>
                  <td>{str(row.label)}</td><td>{str(row.service)}</td>
                  <td className="ltr mono break"><code style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{str(row.value)}</code> {row.secret ? <span title={t("This label classifies the setting; it does not hide or encrypt its value.")}><Badge tone="warn">{t("secret")}</Badge></span> : null}<CopyButton text={str(row.value)} label={t("Copy full value")} /></td>
                  <td><Locations sid={sid} items={row.locations} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "firebase" && <FirebasePanel sid={sid} info={inv.firebase as Row | null} results={firebase} enabled={keyChecks} />}

      {ask !== undefined && (
        <Confirm title={t("Test {0} keys?", ask?.length ?? eligible.length)} confirm={t("Yes, I may test them")} onConfirm={testSelected} onClose={() => setAsk(undefined)}>
          <div className="stack-8">
            <p>{t("Selected keys are sent only to their provider's supported read-only checks. Each service operation is reported separately. No data is written or changed.")}</p>
            {ask === null && <p>{t("Discovered Firebase resources are included with one page, one object and no object-content download.")}</p>}
            <Notice tone="info">{t("Public app configuration keys can be expected in an app. Review restrictions and the operation's evidence; rotate exposed secret credentials when warranted.")}</Notice>
          </div>
        </Confirm>
      )}
    </div>
  );
}

function ResourceTable({ sid, resources, enabled, onTested }: {
  sid: string; resources: BackendResource[]; enabled: boolean; onTested: () => void;
}) {
  const { toast } = useApp();
  const [open, setOpen] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  async function test(resource: BackendResource) {
    setBusy(true);
    try {
      await api.post(`/api/scans/${sid}/keys/firebase`, {
        target: { kind: resource.kind, target: resource.target || resource.endpoint, path: resource.path || "" },
        read_content: false, page_limit: 1, object_limit: 1, authorized: true });
      toast(t("Checked. The result is kept with the scan."), "ok");
      onTested();
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <div className="card-head"><Icon name="globe" /><h3 className="grow">{t("Backend access without signing in (Firebase)")}</h3><Badge>{resources.length}</Badge></div>
      <div className="card-body small dim">{t("Each result covers the specific Firebase resource and operation shown. Anonymous access can be intended for public data; inspect the evidence before treating it as a data exposure.")}</div>
      <div className="table-wrap" style={{ border: 0, borderRadius: 0 }}>
        <table className="table">
          <thead><tr><th>{t("Resource")}</th><th>{t("Address")}</th><th>{t("Authentication")}</th><th>{t("Danger")}</th><th>{t("Live test")}</th><th /></tr></thead>
          <tbody>
            {resources.map((resource, index) => {
              const a = resource.assessment;
              const status = resource.check?.status || "untested";
              const expanded = open === index;
              return [
                <tr key={index} className="clickable" onClick={() => setOpen(expanded ? null : index)}>
                  <td>{resource.resource}</td>
                  <td className="ltr break mono small" style={{ maxWidth: 320 }}>{resource.endpoint || resource.target}</td>
                  <td>{resource.check ? (status === "invalid"
                    ? <Badge tone="ok">{t("Required")}</Badge>
                    : status === "valid" ? <Badge tone="warn">{t("None (open)")}</Badge> : <Badge>{t("Inconclusive")}</Badge>) : <span className="tiny muted">{t("not tested yet")}</span>}</td>
                  <td><DangerCell assessment={a} /></td>
                  <td>{resource.check ? <Badge tone={status === "valid" ? "bad" : status === "invalid" ? "ok" : ""}>{status === "valid" ? t("Open (exposed)") : status === "invalid" ? t("Protected") : status}</Badge>
                    : <Button size="sm" disabled={!enabled} busy={busy} onClick={(e: MouseEvent) => { e.stopPropagation(); test(resource); }}>{t("Check")}</Button>}</td>
                  <td><Icon name="chevronDown" size={15} /></td>
                </tr>,
                expanded ? (
                  <tr key={index + "-d"}><td colSpan={6} style={{ background: "var(--surface-2)" }}>
                    <div className="stack-8" style={{ padding: "4px 2px" }}>
                      <CheckCounts counts={resource.check?.counts} />
                      <ProbeTable probes={resource.check?.probes} />
                      {a && <div><strong>{t("What an attacker can do")}</strong><p className="small break">{getLang() === "ar" ? a.impact[1] : a.impact[0]}</p></div>}
                      {a && a.reasons?.[0] && <p className="small dim">{getLang() === "ar" ? a.reasons[0][1] : a.reasons[0][0]}</p>}
                      {resource.check?.details && <details className="small"><summary className="dim" style={{ cursor: "pointer" }}>{t("Evidence of the test")}</summary><pre className="block tiny" style={{ maxHeight: 240, direction: "ltr", marginTop: 4 }}>{JSON.stringify(resource.check.details, null, 2)}</pre></details>}
                    </div>
                  </td></tr>
                ) : null,
              ];
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}


function FirebasePanel({ sid, info, results, enabled }: { sid: string; info: Row | null; results: unknown[] | null; enabled: boolean }) {
  const { toast } = useApp();
  const [readContent, setReadContent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState<unknown>(results);
  const targets = (info?.targets || []) as Row[];
  useEffect(() => { setOut(results); }, [results]);

  async function run(target: Row) {
    setBusy(true);
    try {
      const data = await api.post(`/api/scans/${sid}/keys/firebase`, { target, read_content: readContent, page_limit: 1, object_limit: 1, authorized: true });
      setOut(data);
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="card-body stack-12">
        <p className="small dim">{t("Checks whether the app's Firebase database and storage answer without signing in. Only anonymous read requests are sent, within small page and object budgets.")}</p>
        <Switch checked={readContent} onChange={setReadContent} label={t("Also read the first bytes of public objects")} />
        {targets.length ? targets.map((target, index) => (
          <div key={index} className="row">
            <Icon name="globe" />
            <Badge tone="outline">{str(target.kind)}</Badge>
            <code className="ltr grow ellipsis" title={str(target.source)}>{str(target.endpoint || target.target)}{target.path ? "/" + str(target.path) : ""}</code>
            <Button size="sm" busy={busy} disabled={!enabled} onClick={() => run(target)}>{t("Check")}</Button>
          </div>
        )) : <span className="small muted">{t("No Firebase database or bucket address was found.")}</span>}
        {!!info?.project && <details><summary className="small dim" style={{ cursor: "pointer" }}>{t("Firebase project settings")}</summary><pre className="block small">{JSON.stringify(info.project, null, 2)}</pre></details>}
        {!!out && <pre className="block small" style={{ maxHeight: 360 }}>{JSON.stringify(out, null, 2)}</pre>}
      </div>
    </div>
  );
}
