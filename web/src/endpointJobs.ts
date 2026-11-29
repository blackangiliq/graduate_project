// A tab can return to a sequential API check without submitting its requests twice.
import { useEffect, useRef, useState } from "react";
import { api, eventText, followJob, serverSession } from "./api";
import type { Job, JobEvent } from "./types";

const KEY = "sca.endpointJobs";
const active: Record<string, string> = {};
const starting = new Map<string, Promise<string>>();
let initialized: Promise<void> | null = null;
let identity: string | null = null;

function initialize(): Promise<void> {
  if (!initialized) initialized = (async () => {
    identity = await serverSession();
    try {
      const saved = JSON.parse(sessionStorage.getItem(KEY) || "null");
      if (identity && saved?.server === identity && saved.jobs && typeof saved.jobs === "object") {
        for (const [scope, job] of Object.entries(saved.jobs)) {
          if (typeof job === "string" && /^j[\da-z]+$/i.test(job)) active[scope] = job;
        }
      } else sessionStorage.removeItem(KEY);
    } catch { /* Tracking still survives navigation when storage is blocked. */ }
  })();
  return initialized;
}

function persist(): void {
  try {
    if (identity) sessionStorage.setItem(KEY, JSON.stringify({ server: identity, jobs: active }));
  } catch { /* ignore */ }
}

async function restore(scope: string): Promise<string | null> {
  await initialize();
  return starting.has(scope) ? starting.get(scope)!.catch(() => null) : active[scope] || null;
}

function start(scope: string, path: string, body: unknown): Promise<string> {
  if (starting.has(scope)) return starting.get(scope)!;
  const request = (async () => {
    await initialize();
    if (active[scope]) return active[scope];
    const { job } = await api.post<{ job: string }>(path, body);
    active[scope] = job;
    persist();
    return job;
  })().finally(() => { starting.delete(scope); });
  starting.set(scope, request);
  return request;
}

function forget(scope: string, job: string): void {
  if (active[scope] === job) { delete active[scope]; persist(); }
}

interface RunState {
  job: string;
  state: Job["state"];
  progress: number;
  message: string;
  events: JobEvent[];
  result: Record<string, unknown> | null;
  error: string;
  interrupted: boolean;
}

const initial = (job = ""): RunState => ({ job, state: "running", progress: 0, message: "", events: [], result: null, error: "", interrupted: false });

export function useEndpointJob(scope: string, refresh: () => void) {
  const [run, setRun] = useState<RunState | null>(null);
  const [restoring, setRestoring] = useState(true);
  const [cancelling, setCancelling] = useState(false);
  const signal = useRef({ stopped: false });
  const following = useRef<{ stop: { stopped: boolean }; job: string } | null>(null);
  const launching = useRef(false);
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;

  async function observe(job: string, stop: { stopped: boolean }) {
    if ((following.current && !following.current.stop.stopped) || stop.stopped) return;
    const observer = { stop, job };
    following.current = observer;
    let lastRefresh = 0;
    try {
      const final = await followJob(job, (state, fresh) => {
        if (stop.stopped) return;
        setRun((previous) => ({
          ...initial(job), state: state.state, progress: state.progress, error: state.error || "",
          result: state.result || null,
          events: [...(previous?.events || []), ...fresh].slice(-12),
          message: fresh.length ? eventText(fresh[fresh.length - 1]) : previous?.message || "",
        }));
        if (fresh.some((event) => event.kind === "result") && Date.now() - lastRefresh > 1000) {
          lastRefresh = Date.now();
          refreshRef.current();
        }
      }, stop);
      if (stop.stopped) return;
      forget(scope, job);
      setRun((previous) => ({ ...(previous || initial(job)), state: final.state, result: final.result || null, error: final.error || "" }));
      setCancelling(false);
      refreshRef.current();
    } catch (error) {
      if (stop.stopped || (error as { code?: string }).code === "stopped") return;
      const status = (error as { status?: number }).status;
      const interrupted = status !== 403 && status !== 404;
      if (!interrupted) forget(scope, job);
      setRun((previous) => ({ ...(previous || initial(job)), state: "failed", error: (error as Error).message, interrupted }));
      refreshRef.current();
    } finally {
      if (following.current === observer) following.current = null;
    }
  }

  useEffect(() => {
    const stop = { stopped: false };
    signal.current = stop;
    setRestoring(true);
    setRun(null);
    restore(scope).then((job) => {
      if (stop.stopped) return;
      setRestoring(false);
      if (job) { setRun(initial(job)); void observe(job, stop); }
    });
    return () => { stop.stopped = true; };
  }, [scope]);

  async function launch(path: string, body: unknown) {
    if (restoring || launching.current || run?.state === "running" || run?.interrupted) return;
    launching.current = true;
    const stop = signal.current;
    setCancelling(false);
    setRun(initial());
    try {
      const job = await start(scope, path, body);
      if (stop.stopped) return;
      setRun(initial(job));
      await observe(job, stop);
    } catch (error) {
      if (!stop.stopped) setRun({ ...initial(), state: "failed", error: (error as Error).message });
    } finally { launching.current = false; }
  }

  async function cancel() {
    if (!run?.job) return;
    setCancelling(true);
    try {
      await api.post(`/api/jobs/${run.job}/cancel`);
      if (run.interrupted) { setRun(initial(run.job)); void observe(run.job, signal.current); }
    }
    catch (error) { setCancelling(false); setRun((previous) => previous && { ...previous, error: (error as Error).message }); }
  }

  function resume() {
    if (!run?.job || following.current) return;
    const job = run.job;
    setRun(initial(job));
    void observe(job, signal.current);
  }

  function attach(job: string) {
    if (restoring || run || following.current || !/^j[\da-z]+$/i.test(job)) return;
    active[scope] = job;
    persist();
    setRun(initial(job));
    void observe(job, signal.current);
  }

  return { run, restoring, cancelling, busy: restoring || run?.state === "running" || !!run?.interrupted, launch, cancel, resume, attach };
}
