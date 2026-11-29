// One scan per browser tab. Navigation may detach its view, but must not start it again.
import { api, serverSession } from "./api";

export interface ActiveScan {
  job: string;
  target: string;
}

const KEY = "sca.activeScan";
let active: ActiveScan | null = null;
let identity: string | null = null;
let initialized: Promise<void> | null = null;
let starting: Promise<ActiveScan> | null = null;

function initialize(): Promise<void> {
  if (!initialized) initialized = (async () => {
    identity = await serverSession();
    try {
      const saved = JSON.parse(sessionStorage.getItem(KEY) || "null");
      if (identity && saved?.server === identity && typeof saved.job === "string" &&
          /^j[\da-z]+$/i.test(saved.job) && typeof saved.target === "string" && saved.target) {
        active = { job: saved.job, target: saved.target };
      } else {
        sessionStorage.removeItem(KEY);
      }
    } catch { /* Storage unavailable or invalid: keep tracking in memory. */ }
  })();
  return initialized;
}

export async function restoreScan(): Promise<ActiveScan | null> {
  await initialize();
  // The user may return while POST /api/scans is still in flight.
  return starting ? starting.catch(() => null) : active;
}

export function startScan(target: string, options: Record<string, unknown>, save: boolean, lang: string): Promise<ActiveScan> {
  if (starting) return starting;
  starting = (async () => {
    await initialize();
    if (active) return active;
    const { job } = await api.post<{ job: string }>("/api/scans", { target, options, save, lang });
    active = { job, target };
    try {
      if (identity) sessionStorage.setItem(KEY, JSON.stringify({ ...active, server: identity }));
    } catch { /* Navigation still works when browser storage is blocked. */ }
    return active;
  })().finally(() => { starting = null; });
  return starting;
}

export function forgetScan(job: string): void {
  if (active?.job !== job) return;
  active = null;
  try { sessionStorage.removeItem(KEY); } catch { /* ignore */ }
}
