// Shared state: language, theme, server meta, the scan the user is looking at, toasts,
// and the hash route (#/results/h12/findings ...).
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { api } from "./api";
import { setLang as applyLang, type Lang } from "./i18n";
import type { Meta } from "./types";

export type Theme = "system" | "light" | "dark";

export interface Toast {
  id: number;
  text: string;
  tone: "ok" | "bad" | "info";
}

interface AppState {
  lang: Lang;
  setLang: (lang: Lang) => void;
  theme: Theme;
  setTheme: (theme: Theme) => void;
  meta: Meta | null;
  metaError: string;
  reloadMeta: () => void;
  route: string[];
  go: (path: string) => void;
  sid: string;
  setSid: (sid: string) => void;
  toasts: Toast[];
  toast: (text: string, tone?: Toast["tone"]) => void;
  dismiss: (id: number) => void;
}

const AppContext = createContext<AppState>(null as unknown as AppState);

export function useApp(): AppState {
  return useContext(AppContext);
}

function read(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* private window or blocked storage: the setting lasts for this visit only */
  }
}

function parseRoute(): string[] {
  const hash = window.location.hash.replace(/^#\/?/, "");
  return hash ? hash.split("/").map((part) => decodeURIComponent(part)) : ["scan"];
}

let toastId = 0;

export function AppProvider({ children }: { children?: ReactNode }) {
  // ?lang=ar and ?theme=light in the address choose them for this visit (links, screenshots)
  const params = new URLSearchParams(window.location.search);
  const [lang, setLangState] = useState<Lang>(() => {
    const chosen = params.get("lang") || read("sca.lang", "en");
    return chosen === "ar" ? "ar" : "en";
  });
  const [theme, setThemeState] = useState<Theme>(() => {
    const chosen = params.get("theme") || read("sca.theme", "system");
    return (["light", "dark", "system"].includes(chosen) ? chosen : "system") as Theme;
  });
  const [meta, setMeta] = useState<Meta | null>(null);
  const [metaError, setMetaError] = useState("");
  const [route, setRoute] = useState<string[]>(parseRoute);
  const [sid, setSidState] = useState<string>(() => read("sca.sid", ""));
  const [toasts, setToasts] = useState<Toast[]>([]);

  applyLang(lang);

  const setLang = useCallback((next: Lang) => {
    write("sca.lang", next);
    applyLang(next);
    setLangState(next);
  }, []);

  const setTheme = useCallback((next: Theme) => {
    write("sca.theme", next);
    setThemeState(next);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", theme);
  }, [theme]);

  const reloadMeta = useCallback(() => {
    api.get<Meta>("/api/meta")
      .then((data) => { setMeta(data); setMetaError(""); })
      .catch((error: Error) => setMetaError(error.message));
  }, []);

  useEffect(() => { reloadMeta(); }, [reloadMeta]);

  useEffect(() => {
    const onHash = () => setRoute(parseRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const go = useCallback((path: string) => {
    const next = "#/" + path.replace(/^#?\/?/, "");
    if (window.location.hash !== next) window.location.hash = next;
    else setRoute(parseRoute());
    const main = document.querySelector(".main");
    if (main) main.scrollTop = 0;
  }, []);

  const setSid = useCallback((next: string) => {
    write("sca.sid", next);
    setSidState(next);
  }, []);

  const dismiss = useCallback((id: number) => {
    setToasts((list) => list.filter((item) => item.id !== id));
  }, []);

  const toast = useCallback((text: string, tone: Toast["tone"] = "info") => {
    toastId += 1;
    const id = toastId;
    setToasts((list) => [...list.slice(-3), { id, text, tone }]);
    setTimeout(() => dismiss(id), tone === "bad" ? 9000 : 4500);
  }, [dismiss]);

  const value = useMemo<AppState>(() => ({
    lang, setLang, theme, setTheme, meta, metaError, reloadMeta, route, go, sid, setSid,
    toasts, toast, dismiss,
  }), [lang, setLang, theme, setTheme, meta, metaError, reloadMeta, route, go, sid, setSid,
    toasts, toast, dismiss]);

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

/** A small data loader: {data, error, loading, reload}. */
export function useLoad<T>(loader: () => Promise<T>, deps: readonly unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let alive = true;
    setLoading(true);
    loader()
      .then((value) => { if (alive) { setData(value); setError(""); } })
      .catch((err: Error) => { if (alive) setError(err.message); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { data, setData, error, loading, reload };
}
