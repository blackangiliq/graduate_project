// Runtime analysis of an Android app: capture what the app does on a test device or
// emulator (lab only), or import a capture made elsewhere.
import { useRef, useState } from "react";
import { api, eventText, followJob, saveText } from "../../api";
import { t, when } from "../../i18n";
import { useApp, useLoad } from "../../store";
import { Badge, Button, Drawer, Empty, ErrorBox, Field, Loading, Notice, Spinner, Switch } from "../../ui";

type Row = Record<string, unknown>;
const str = (v: unknown) => (v === undefined || v === null ? "" : String(v));

export function RuntimeView({ sid }: { sid: string }) {
  const { toast, meta } = useApp();
  const env = useLoad(() => api.get<Row>("/api/runtime/environment"), []);
  const sessions = useLoad(() => api.get<{ sessions: Row[] }>(`/api/scans/${sid}/runtime/sessions`), [sid]);
  const [serial, setSerial] = useState("");
  const [duration, setDuration] = useState(60);
  const [nativeHooks, setNativeHooks] = useState(false);
  const [running, setRunning] = useState("");
  const [open, setOpen] = useState<Row | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const devices = ((env.data?.devices || []) as Row[]).filter((d) => str(d.state || "device") === "device");
  const ready = !!env.data?.available && !!devices.length;
  const reasons = (env.data?.reasons || []) as string[];

  async function capture() {
    setRunning(t("Starting…"));
    try {
      const { job } = await api.post<{ job: string }>(`/api/scans/${sid}/runtime/capture`, { serial: serial || str(devices[0]?.serial), duration, native_hooks: nativeHooks });
      const final = await followJob(job, (_, fresh) => { if (fresh.length) setRunning(eventText(fresh[fresh.length - 1])); });
      if (final.state === "done") { toast(t("The capture was saved."), "ok"); sessions.reload(); }
      else toast(final.error || t("The capture stopped."), "bad");
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setRunning("");
    }
  }

  async function importFile(file: File) {
    try {
      await api.upload(`/api/scans/${sid}/runtime/import`, file);
      toast(t("The capture was imported."), "ok");
      sessions.reload();
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  async function view(session: Row) {
    try {
      setOpen(await api.get<Row>(`/api/runtime/sessions/${encodeURIComponent(str(session.capture_id))}?sid=${encodeURIComponent(sid)}`));
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  return (
    <div className="stack-16">
      <Notice tone="info">{t("Runtime analysis installs the app on a test emulator you control and records its network, storage and crypto activity. It never runs on this computer's own apps. The findings stay static: a capture only adds evidence.")}</Notice>
      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-head"><h3>{t("Capture on a test device")}</h3>{env.loading && <Spinner />}</div>
          <div className="card-body stack-12">
            <ErrorBox error={env.error} onRetry={env.reload} />
            {env.data && (
              <div className="stack-8 small">
                <div className="row"><Badge tone={env.data.available ? "ok" : "warn"}>{env.data.available ? t("Lab ready") : t("Lab not ready")}</Badge>
                  <Button size="sm" kind="ghost" icon="refresh" onClick={env.reload}>{t("Refresh devices")}</Button></div>
                {reasons.map((r) => <div key={r} className="dim">• {r}</div>)}
              </div>
            )}
            {devices.length > 0 && (
              <Field label={t("Device")}>
                <select className="select" value={serial} onChange={(e: Event) => setSerial((e.target as HTMLSelectElement).value)}>
                  {devices.map((d) => <option key={str(d.serial)} value={str(d.serial)}>{str(d.serial)} · {str(d.name)} ({str(d.kind)})</option>)}
                </select>
              </Field>
            )}
            <Field label={t("Duration (seconds)")}>
              <input className="input" type="number" min={10} max={300} value={duration} onChange={(e: Event) => setDuration(Number((e.target as HTMLInputElement).value))} style={{ width: 120 }} />
            </Field>
            <Switch checked={nativeHooks} onChange={setNativeHooks} label={t("Also hook native libraries")} />
            <div className="row">
              <Button kind="primary" icon="activity" disabled={!ready || !!running || meta?.hosted} onClick={capture}>{t("Start the capture")}</Button>
              {running && <span className="row small dim"><Spinner />{running}</span>}
            </div>
            {!ready && !env.loading && <span className="small muted">{t("No prepared test emulator was found. See the Guide for the runtime lab setup.")}</span>}
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h3>{t("Captures of this scan")}</h3>
            <Button size="sm" icon="upload" onClick={() => fileInput.current?.click()}>{t("Import")}</Button>
            <input ref={fileInput} type="file" accept=".json" hidden onChange={(e: Event) => { const input = e.target as HTMLInputElement; if (input.files?.[0]) importFile(input.files[0]); input.value = ""; }} />
          </div>
          <div className="card-body">
            {sessions.loading && !sessions.data ? <Loading /> : sessions.data?.sessions?.length ? (
              <div className="col">
                {sessions.data.sessions.map((session) => (
                  <div key={str(session.capture_id)} className="row">
                    <div className="grow"><strong>{str(session.package || session.capture_id)}</strong><div className="tiny muted">{when(str(session.started_at))} · {t("{0} events, {1} observations", str(session.event_count ?? 0), str(session.observation_count ?? 0))} · {str(session.status)}</div></div>
                    <Button size="sm" onClick={() => view(session)}>{t("Open")}</Button>
                  </div>
                ))}
              </div>
            ) : <Empty title={t("No captures yet")} icon="activity" />}
          </div>
        </div>
      </div>
      {open && (
        <Drawer wide title={t("Runtime capture")} onClose={() => setOpen(null)}
          actions={<Button size="sm" icon="download" onClick={() => saveText(JSON.stringify(open, null, 2), "runtime-capture.json")}>JSON</Button>}>
          <RuntimeSession data={open} />
        </Drawer>
      )}
    </div>
  );
}

function RuntimeSession({ data }: { data: Row }) {
  const [text, setText] = useState("");
  const observations = ((data.observations || data.events || []) as Row[]);
  const needle = text.toLowerCase();
  const shown = needle ? observations.filter((o) => JSON.stringify(o).toLowerCase().includes(needle)) : observations;
  return (
    <div className="stack-12">
      <input className="input" placeholder={t("Filter…")} value={text} onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
      {shown.length ? shown.slice(0, 400).map((o, index) => (
        <div key={index} className="card card-pad small">
          <div className="row"><Badge tone="accent">{str(o.kind || o.type)}</Badge><span className="grow break">{str(o.title || o.summary || o.message)}</span></div>
          <pre className="block tiny" style={{ marginTop: 6, maxHeight: 160 }}>{JSON.stringify(o, null, 2)}</pre>
        </div>
      )) : <pre className="block small">{JSON.stringify(data, null, 2)}</pre>}
    </div>
  );
}
