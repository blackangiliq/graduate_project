// The client side of the JSON API. Every request carries the token the server wrote into
// index.html; downloads are fetched with the token too and saved through a blob URL.
import type { Job, JobEvent } from "./types";

function token(): string {
  const meta = document.querySelector('meta[name="sca-token"]');
  return meta?.getAttribute("content") || "";
}

/** Identify this server run without keeping its API token in browser storage. */
export async function serverSession(): Promise<string | null> {
  try {
    const value = token();
    if (!value) return null;
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  } catch {
    return null; // Non-secure hosted origins can still track a scan within this page.
  }
}

export class ApiError extends Error {
  code: string;
  status: number;
  constructor(message: string, code: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown, raw?: Blob | ArrayBuffer): Promise<T> {
  const headers: Record<string, string> = { "X-SCA-Token": token() };
  let payload: BodyInit | undefined;
  if (raw !== undefined) {
    headers["Content-Type"] = "application/octet-stream";
    payload = raw as BodyInit;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  let response: Response;
  try {
    response = await fetch(path, { method, headers, body: payload, credentials: "same-origin" });
  } catch {
    throw new ApiError("The analyzer server cannot be reached. Is it still running?", "offline", 0);
  }
  const type = response.headers.get("Content-Type") || "";
  if (!response.ok) {
    let message = response.statusText || "Request failed";
    let code = "failed";
    if (type.includes("json")) {
      const data = await response.json().catch(() => null);
      if (data?.error) {
        message = data.error.message || message;
        code = data.error.code || code;
      }
    }
    throw new ApiError(message, code, response.status);
  }
  if (type.includes("json")) return (await response.json()) as T;
  return (await response.text()) as unknown as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  put: <T>(path: string, body: unknown = {}) => request<T>("PUT", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
  upload: <T>(path: string, data: Blob) => request<T>("POST", path, undefined, data),
};

export function q(params: Record<string, string | number | boolean | null | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  return parts.length ? "?" + parts.join("&") : "";
}

/** Download a file from the API and offer it to the user. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const response = await fetch(path, { headers: { "X-SCA-Token": token() } });
  if (!response.ok) {
    let message = response.statusText;
    const data = await response.json().catch(() => null);
    if (data?.error?.message) message = data.error.message;
    throw new ApiError(message, "failed", response.status);
  }
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
  const name = match ? decodeURIComponent(match[1]) : fallbackName;
  saveBlob(blob, name);
}

export function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function saveText(text: string, name: string, type = "application/json"): void {
  saveBlob(new Blob([text], { type }), name);
}

/** Follow a background job until it ends; every new event is passed to onEvent. */
export async function followJob(
  job: string,
  onUpdate: (state: Job, fresh: JobEvent[]) => void,
  signal?: { stopped: boolean },
): Promise<Job> {
  let after = -1;
  let failures = 0;
  for (;;) {
    if (signal?.stopped) throw new ApiError("stopped", "stopped", 0);
    let state: Job;
    try {
      state = await api.get<Job>(`/api/jobs/${encodeURIComponent(job)}${q({ after })}`);
      failures = 0;
    } catch (error) {
      failures += 1;
      if (failures > 8) throw error;
      await sleep(1000);
      continue;
    }
    const fresh = state.events || [];
    if (fresh.length) after = fresh[fresh.length - 1].i;
    onUpdate(state, fresh);
    if (state.state !== "running") return state;
    await sleep(fresh.length ? 300 : 600);
  }
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The text of a job event in the interface language (scan events carry Arabic too). */
export function eventText(event: { text: string; text_ar?: string }): string {
  return document.documentElement.lang === "ar" && event.text_ar ? event.text_ar : event.text;
}
