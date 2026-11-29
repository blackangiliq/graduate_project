// New scan: choose a folder or an app file, see what it holds, press Analyze.
import { useEffect, useMemo, useRef, useState } from "react";
import { api, eventText, followJob, q } from "../api";
import { Icon } from "../icons";
import { getLang, LANGUAGE_NAMES, num, pick, t, when } from "../i18n";
import { useApp, useLoad } from "../store";
import { forgetScan, restoreScan, startScan, type ActiveScan } from "../scanSession";
import type { Detection, Job, JobEvent, ScanOption } from "../types";
import { Badge, Button, ErrorBox, Notice, Spinner, Switch, basename, useDebounced } from "../ui";

const OPTIONS_KEY = "sca.scanOptions";

function readOptions(): Record<string, unknown> {
  try {
    return JSON.parse(localStorage.getItem(OPTIONS_KEY) || "{}");
  } catch {
    return {};
  }
}

function writeOptions(values: Record<string, unknown>): void {
  try {
    localStorage.setItem(OPTIONS_KEY, JSON.stringify(values));
  } catch {
    /* storage blocked: the choice lasts for this visit */
  }
}

const STACK_LETTERS: Record<string, string> = {
  "android-app": "APK", flutter: "Fl", android: "An", kotlin: "Kt", "react-native": "RN",
  nextjs: "N", express: "Ex", nestjs: "Ne", fastify: "Fy", react: "Re", vue: "Vu", nodejs: "JS",
  javascript: "JS", laravel: "La", php: "php", django: "Dj", flask: "Fk", fastapi: "FA",
  python: "Py", spring: "Sp", java: "Jv",
};

export function StackChips({ detection }: { detection: Pick<Detection, "stack"> }) {
  const stacks = detection.stack?.stacks || [];
  if (!stacks.length) return <span className="muted small">{t("No framework recognised yet; every supported file is still scanned.")}</span>;
  return (
    <div className="detect">
      {stacks.map((stack) => (
        <span key={stack.id} className="stack-chip" title={t("Recognised from: {0}", stack.evidence.join(", "))}>
          <span className={`icon cat-${stack.category}`}>{STACK_LETTERS[stack.id] || stack.name.slice(0, 2)}</span>
          {stack.name}
        </span>
      ))}
    </div>
  );
}

interface Running extends ActiveScan {
  progress: number;
  steps: JobEvent[];
  current: string;
  state: Job["state"];
  error: string;
  retryable: boolean;
}

function initialRunning(scan: ActiveScan): Running {
  return { ...scan, progress: 0, steps: [], current: t("Starting…"), state: "running", error: "", retryable: false };
}

export function ScanPage() {
  const { meta, go, setSid, toast } = useApp();
  const features = meta?.features || {};
  const [target, setTarget] = useState(() => {
    const given = new URLSearchParams(window.location.search).get("target");
    if (given) return given;
    try { return localStorage.getItem("sca.target") || ""; } catch { return ""; }
  });
  const [detection, setDetection] = useState<Detection | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [detectError, setDetectError] = useState("");
  const [uploading, setUploading] = useState("");
  const [over, setOver] = useState(false);
  const [showOptions, setShowOptions] = useState(false);
  const [values, setValues] = useState<Record<string, unknown>>(readOptions);
  const [save, setSave] = useState(true);
  const [running, setRunning] = useState<Running | null>(null);
  const [restoring, setRestoring] = useState(true);
  const fileInput = useRef<HTMLInputElement>(null);
  const stop = useRef({ stopped: false });
  const launching = useRef(false);
  const tracking = useRef(false);
  const options = useLoad(() => api.get<ScanOption[]>("/api/scan-options"), []);
  const debounced = useDebounced(target.trim(), 450);

  useEffect(() => {
    const signal = { stopped: false };
    stop.current = signal;
    restoreScan().then((scan) => {
      if (signal.stopped) return;
      if (scan) {
        setTarget(scan.target);
        setRunning(initialRunning(scan));
        void track(scan, signal);
      }
      setRestoring(false);
    });
    return () => { signal.stopped = true; };
  }, []);

  useEffect(() => {
    try { localStorage.setItem("sca.target", target); } catch { /* ignore */ }
  }, [target]);

  useEffect(() => {
    if (!debounced) { setDetection(null); setDetectError(""); return; }
    let alive = true;
    setDetecting(true);
    api.post<Detection>("/api/detect", { path: debounced })
      .then((data) => { if (alive) { setDetection(data); setDetectError(""); } })
      .catch((error: Error) => { if (alive) { setDetection(null); setDetectError(error.message); } })
      .finally(() => { if (alive) setDetecting(false); });
    return () => { alive = false; };
  }, [debounced]);

  const grouped = useMemo(() => {
    const groups = new Map<string, ScanOption[]>();
    for (const option of options.data || []) {
      if (option.key === "save_scan") continue;          // the "Keep in history" switch
      const name = pick(option.group);
      if (!groups.has(name)) groups.set(name, []);
      groups.get(name)!.push(option);
    }
    return [...groups.entries()];
  }, [options.data, getLang()]);

  const effective = (option: ScanOption) => (option.key in values ? values[option.key] : option.default);
  const changed = (options.data || []).filter((option) => option.key in values && values[option.key] !== option.default).length;

  function setOption(key: string, value: unknown) {
    const next = { ...values, [key]: value };
    setValues(next);
    writeOptions(next);
  }

  async function browse(kind: "folder" | "file") {
    try {
      const data = await api.post<{ path: string | null }>("/api/browse", { kind });
      if (data.path) setTarget(data.path);
    } catch (error) {
      toast((error as Error).message, "bad");
    }
  }

  async function upload(files: FileList | File[]) {
    const list = [...files];
    if (!list.length) return;
    const set = list.length > 1 ? Math.random().toString(36).slice(2, 10) : "";
    try {
      let path = "";
      for (const file of list) {
        setUploading(t("Uploading {0}…", file.name));
        const data = await api.upload<{ path: string }>(`/api/upload${q({ name: file.name, set })}`, file);
        path = data.path;
      }
      setTarget(path);
      toast(list.length > 1 ? t("{0} files uploaded as one app", list.length) : t("{0} uploaded", list[0].name), "ok");
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setUploading("");
    }
  }

  async function analyze(path = target.trim()) {
    if (!path || restoring || running || launching.current) return;
    launching.current = true;
    const chosen: Record<string, unknown> = {};
    for (const option of options.data || []) {
      if (option.available === false || option.key === "save_scan") continue;
      chosen[option.key] = effective(option);
    }
    const signal = stop.current;
    setRunning(initialRunning({ job: "", target: path }));
    try {
      const scan = await startScan(path, chosen, features.history !== false && save, getLang());
      if (signal.stopped) return;
      setRunning(initialRunning(scan));
      await track(scan, signal);
    } catch (error) {
      if (!signal.stopped) setRunning((r) => r && { ...r, state: "failed", error: (error as Error).message });
    } finally {
      launching.current = false;
    }
  }

  async function track(scan: ActiveScan, signal: { stopped: boolean }) {
    if (tracking.current || signal.stopped) return;
    tracking.current = true;
    try {
      const final = await followJob(scan.job, (state, fresh) => {
        if (signal.stopped) return;
        setRunning((r) => {
          if (!r) return r;
          const steps = [...r.steps];
          let current = r.current;
          for (const event of fresh) {
            if (event.kind === "file") current = eventText(event);
            else { steps.push(event); current = eventText(event); }
          }
          return { ...r, progress: state.progress, steps: steps.slice(-80), current, state: state.state, error: state.error || "" };
        });
      }, signal);
      if (signal.stopped) return;
      forgetScan(scan.job);
      if (final.state === "done" && final.result?.sid) {
        const sid = String(final.result.sid);
        setSid(sid);
        go(`results/${sid}`);
      } else if (final.state === "cancelled") {
        toast(t("The scan was stopped."), "info");
        setRunning(null);
      }
    } catch (error) {
      if (signal.stopped || (error as { code?: string }).code === "stopped") return;
      const status = (error as { status?: number }).status;
      const retryable = status !== 403 && status !== 404;
      if (!retryable) forgetScan(scan.job);
      setRunning((r) => r && { ...r, state: "failed", error: (error as Error).message, retryable });
    } finally {
      tracking.current = false;
    }
  }

  function retryTracking() {
    if (!running?.job) return;
    const scan = { job: running.job, target: running.target };
    setRunning(initialRunning(scan));
    void track(scan, stop.current);
  }

  async function cancel() {
    if (running?.job) await api.post(`/api/jobs/${running.job}/cancel`).catch(() => undefined);
  }

  if (running) {
    const pct = Math.round(running.progress * 100);
    return (
      <div className="page" style={{ maxWidth: 900 }}>
        <div className="page-head"><div className="grow"><h1>{t("Analyzing {0}", basename(running.target))}</h1><p className="ltr small">{running.target}</p></div></div>
        <div className="card card-pad stack-12">
          <div className="row"><strong className="grow">{running.retryable ? t("Scan progress unavailable") : running.state === "failed" ? t("The scan failed") : t("{0}% done", pct)}</strong>
            {running.state === "running" && <Button icon="stop" onClick={cancel}>{t("Stop")}</Button>}
            {running.retryable && <Button icon="refresh" onClick={retryTracking}>{t("Resume tracking")}</Button>}
            {running.state === "failed" && !running.retryable && <Button onClick={() => setRunning(null)}>{t("Back")}</Button>}
          </div>
          <div className="progress"><div style={{ width: `${pct}%` }} /></div>
          {running.state === "running" && <div className="row small dim"><Spinner /><span className="ellipsis grow">{running.current}</span></div>}
          <ErrorBox error={running.error} />
          {running.retryable && <p className="small dim">{t("The scan may still be running. Resume tracking to reconnect without starting another scan.")}</p>}
          <div className="steps">
            {running.steps.map((step, index) => {
              const last = index === running.steps.length - 1 && running.state === "running";
              const tone = step.kind === "warn" ? "warn" : last ? "run" : "done";
              return (
                <div key={step.i} className={`step ${tone}`}>
                  <span className="mark">{tone === "done" ? "✓" : tone === "warn" ? "!" : ""}</span>
                  <span className="text break">{eventText(step)}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    );
  }

  const kindLabel = detection?.kind === "app" ? t("Android app file") : detection?.kind === "file" ? t("Single file") : detection?.kind === "folder" ? t("Project folder") : "";
  const languages = Object.entries(detection?.stack?.languages || {}).slice(0, 8);
  const canScan = !restoring && !!target.trim() && (!detection || detection.exists) && !uploading;

  return (
    <div className="page" style={{ maxWidth: 1080 }}>
      <div className="page-head">
        <div className="grow">
          <h1>{t("What should be analyzed?")}</h1>
          <p>{t("Choose a project folder (Android, Flutter, Node.js, Next.js, Express, Python, PHP, Laravel, Kotlin, Java) or an Android app file (APK, AAB). The analyzer recognises what it holds and runs the right checks. Your code is never run.")}</p>
        </div>
      </div>

      <div
        className={`dropzone stack-12 ${over ? "over" : ""}`}
        onDragOver={(e: DragEvent) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e: DragEvent) => { e.preventDefault(); setOver(false); if (e.dataTransfer?.files?.length) upload(e.dataTransfer.files); }}
      >
        <div className="target-row">
          {(features.server_paths !== false || !meta?.hosted) && (
            <input
              className="input lg ltr"
              placeholder={meta?.hosted ? t("Path inside the scan folder") : t("C:\\projects\\my-app  or  C:\\apps\\app-release.apk")}
              value={target}
              onChange={(e: Event) => setTarget((e.target as HTMLInputElement).value)}
              onKeyDown={(e: KeyboardEvent) => { if (e.key === "Enter" && canScan) analyze(); }}
              aria-label={t("Folder or file to analyze")}
              spellCheck={false}
            />
          )}
          {features.native_dialogs !== false && !meta?.hosted && <>
            <Button icon="folder" onClick={() => browse("folder")}>{t("Folder…")}</Button>
            <Button icon="phone" onClick={() => browse("file")}>{t("App file…")}</Button>
          </>}
          {features.uploads !== false && <Button icon="upload" onClick={() => fileInput.current?.click()} busy={!!uploading}>{t("Upload")}</Button>}
          <input ref={fileInput} type="file" multiple hidden accept=".apk,.aab,.apks,.xapk,.apkm,.zip"
            onChange={(e: Event) => { const input = e.target as HTMLInputElement; if (input.files) upload(input.files); input.value = ""; }} />
        </div>
        <div className="small muted">{uploading || t("You can also drop an APK, AAB or a ZIP of a project here. Several APKs dropped together are read as one split app.")}</div>

        {(detecting || detection || detectError) && (
          <div className="card card-pad stack-8" style={{ boxShadow: "none" }}>
            {detecting && <div className="row small dim"><Spinner />{t("Looking at the files…")}</div>}
            {detectError && <ErrorBox error={detectError} />}
            {detection && !detecting && (
              detection.exists ? <>
                <div className="row">
                  <Badge tone="accent">{kindLabel}</Badge>
                  {detection.stack?.files ? <span className="small muted">{t("{0} files", num(detection.stack.files))}{detection.stack.truncated ? " +" : ""}</span> : null}
                  {languages.map(([language, count]) => <Badge key={language} tone="outline">{LANGUAGE_NAMES[language] || language} · {num(count)}</Badge>)}
                </div>
                <StackChips detection={detection} />
                {detection.note && <div className="small dim">{getLang() === "ar" && detection.note_ar ? detection.note_ar : detection.note}</div>}
                {detection.split_error && <Notice tone="warn">{detection.split_error}</Notice>}
                {!!detection.adjacent_apks?.length && detection.adjacent_folder && (
                  <div className="row small">
                    <Icon name="phone" size={15} />
                    <span className="grow">{t("{0} more APK parts lie next to this file.", detection.adjacent_apks.length - 1)}</span>
                    <Button size="sm" onClick={() => setTarget(detection.adjacent_folder!)}>{t("Include them")}</Button>
                  </div>
                )}
                {!!detection.split_apks?.length && <Notice tone="info">{t("Split app: {0} APK files are read together.", detection.split_apks.length)}</Notice>}
                {detection.previous && (
                  <div className="row small">
                    <Icon name="history" size={15} />
                    <span className="grow">{t("Analyzed before on {0}: grade {1} ({2}/100).", when(detection.previous.started_at), detection.previous.grade, detection.previous.score)}</span>
                    <Button size="sm" onClick={() => { setSid(detection.previous!.sid); go(`results/${detection.previous!.sid}`); }}>{t("Open that result")}</Button>
                  </div>
                )}
              </> : <Notice tone="warn">{t("This path does not exist.")}</Notice>
            )}
          </div>
        )}

        <div className="row">
          <Button kind="primary" size="lg" icon="play" disabled={!canScan} onClick={() => analyze()}>{t("Analyze")}</Button>
          {restoring && <span className="row small dim"><Spinner />{t("Checking for an active scan…")}</span>}
          {features.history !== false && <Switch checked={save} onChange={setSave} label={t("Keep in history")} />}
          <span className="spacer" />
          <Button kind="ghost" icon="settings" onClick={() => setShowOptions(!showOptions)}>
            {t("Scan settings")}{changed ? ` (${t("{0} changed", changed)})` : ""}
          </Button>
        </div>
      </div>

      {showOptions && (
        <div className="card" style={{ marginTop: 14 }}>
          <div className="card-head">
            <h2>{t("Scan settings")}</h2>
            <Button size="sm" kind="ghost" icon="refresh" onClick={() => { setValues({}); writeOptions({}); }} disabled={!changed}>{t("Defaults")}</Button>
          </div>
          <div className="card-body">
            <ErrorBox error={options.error} onRetry={options.reload} />
            {options.loading && <Spinner />}
            <div className="grid-2" style={{ alignItems: "start" }}>
              {grouped.map(([group, list]) => (
                <div key={group} className="option-group">
                  <h3>{group}</h3>
                  {list.map((option) => (
                    <div key={option.key} className="option" style={{ opacity: option.available === false ? 0.55 : 1 }}>
                      <span style={{ fontWeight: 600 }}>{pick(option.label)}</span>
                      {option.type === "bool" ? (
                        <Switch checked={!!effective(option)} disabled={option.available === false} onChange={(v) => setOption(option.key, v)} />
                      ) : option.type === "choice" ? (
                        <select className="select" style={{ width: "auto" }} value={String(effective(option))} disabled={option.available === false}
                          onChange={(e: Event) => setOption(option.key, (e.target as HTMLSelectElement).value)}>
                          {(option.choices || []).map((choice) => <option key={String(choice)} value={String(choice)}>{String(choice)}</option>)}
                        </select>
                      ) : option.type === "text" ? (
                        <input className="input" style={{ width: 200 }} value={String(effective(option) ?? "")} placeholder={option.placeholder} disabled={option.available === false}
                          onChange={(e: Event) => setOption(option.key, (e.target as HTMLInputElement).value)} />
                      ) : (
                        <input className="input" type="number" style={{ width: 96 }} value={Number(effective(option))} min={option.min} max={option.max} step={option.step} disabled={option.available === false}
                          onChange={(e: Event) => setOption(option.key, Number((e.target as HTMLInputElement).value))} />
                      )}
                      <span className="help">{pick(option.help)}{option.note ? ` — ${option.note}` : ""}</span>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {!meta?.hosted && meta?.features?.samples !== false && !!(meta?.samples?.length || meta?.labs?.length) && (
        <div style={{ marginTop: 22 }}>
          <h2 style={{ marginBottom: 10 }}>{t("Try it on a sample")}</h2>
          <div className="grid-4">
            {[...(meta?.samples || []).map((s) => ({ ...s, name: getLang() === "ar" && s.name_ar ? s.name_ar : s.name, present: true, language: "", about: undefined })), ...(meta?.labs || [])].filter((s) => s.present).slice(0, 16).map((sample) => (
              <button key={sample.id} className="sample-card" onClick={() => { setTarget(sample.path); }} title={sample.about ? pick(sample.about) : sample.path}>
                <strong>{sample.name}</strong>
                <span className="small muted">{sample.language ? LANGUAGE_NAMES[sample.language] || sample.language : t("Sample project")}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
