import { useEffect, useRef } from "react";
import { Icon, BrandMark } from "./icons";
import { t } from "./i18n";
import { useApp } from "./store";
import { Button, ErrorBox } from "./ui";
import { ScanPage } from "./pages/ScanPage";
import { ResultsPage } from "./pages/ResultsPage";
import { RulesPage } from "./pages/RulesPage";
import { AiPage } from "./pages/AiPage";
import { HistoryPage } from "./pages/HistoryPage";
import { GuidePage } from "./pages/GuidePage";
import { ResearchPage } from "./pages/research/ResearchPage";

const NAV = [
  { id: "scan", label: "New scan", icon: "scan" },
  { id: "results", label: "Results", icon: "results" },
  { id: "rules", label: "Rules", icon: "rules", feature: "rules" },
  { id: "ai", label: "AI Lab", icon: "spark", feature: "ai" },
  { id: "history", label: "History", icon: "history", feature: "history" },
  { id: "research", label: "Project evaluation", icon: "flask" },
  { id: "guide", label: "Guide", icon: "guide" },
];

export function App() {
  const { route, go, meta, metaError, reloadMeta, lang, setLang, theme, setTheme, sid, toasts, dismiss } = useApp();
  const page = route[0] || "scan";
  const features = meta?.features || {};
  const visible = NAV.filter((item) => !item.feature || features[item.feature] !== false);
  const nextTheme = theme === "dark" ? "light" : theme === "light" ? "system" : "dark";
  const navigation = useRef<HTMLElement>(null);

  useEffect(() => {
    // Keep the current destination visible in the horizontally scrolling mobile nav.
    const bar = navigation.current;
    if (bar && bar.scrollWidth > bar.clientWidth) {
      bar.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }, [page, lang, meta]);

  return (
    <div className="shell">
      <nav ref={navigation} className="sidebar" aria-label={t("Main")}>
        <div className="brand">
          <BrandMark />
          <div>
            <div className="brand-name">{t("Secure Code Analyzer")}</div>
            <div className="brand-sub">{t("Android & web security")}</div>
          </div>
        </div>
        {visible.map((item) => (
          <button
            key={item.id}
            className={`nav-item ${page === item.id ? "active" : ""}`}
            aria-current={page === item.id ? "page" : undefined}
            onClick={() => go(item.id === "results" && sid ? `results/${sid}` : item.id)}
          >
            <Icon name={item.icon} size={17} />
            <span>{t(item.label)}</span>
          </button>
        ))}
        <div className="nav-foot">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <Button size="sm" kind="ghost" icon="lang" onClick={() => setLang(lang === "ar" ? "en" : "ar")} title={t("Language")}>
              {lang === "ar" ? "English" : "العربية"}
            </Button>
            <Button size="sm" kind="ghost" icon={theme === "dark" ? "moon" : theme === "light" ? "sun" : "settings"} onClick={() => setTheme(nextTheme)}
              title={t("Theme: {0}", t(theme === "system" ? "system" : theme))} />
          </div>
          <div className="tiny muted" style={{ padding: "0 8px" }}>
            {meta ? `v${meta.version}` : ""}{meta?.hosted ? " · " + t("hosted") : ""}
          </div>
        </div>
      </nav>
      <main className="main" id="main">
        {metaError && <div className="page"><ErrorBox error={metaError} onRetry={reloadMeta} /></div>}
        {page === "scan" && <ScanPage />}
        {page === "results" && <ResultsPage sid={route[1] || sid} tab={route[2] || "overview"} item={route[3]} />}
        {page === "rules" && <RulesPage ruleId={route[1]} />}
        {page === "ai" && <AiPage tab={route[1] || "auditor"} />}
        {page === "history" && <HistoryPage />}
        {page === "research" && <ResearchPage />}
        {page === "guide" && <GuidePage doc={route[1]} />}
      </main>
      <div className="toasts" aria-live="polite">
        {toasts.map((toast) => (
          <div key={toast.id} className={`toast ${toast.tone}`}>
            <span className="grow break">{toast.text}</span>
            <button className="btn ghost sm icon" style={{ color: "inherit" }} onClick={() => dismiss(toast.id)} aria-label={t("Close")}><Icon name="x" size={14} /></button>
          </div>
        ))}
      </div>
    </div>
  );
}
