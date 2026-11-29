// Guide: the documents of the analyzer, in English or Arabic.
import { api, q } from "../api";
import { getLang, pick, t } from "../i18n";
import { Markdown } from "../markdown";
import { useApp, useLoad } from "../store";
import type { Pair } from "../types";
import { ErrorBox, Loading } from "../ui";

export function GuidePage({ doc }: { doc?: string }) {
  const { go, lang } = useApp();
  const docs = useLoad(() => api.get<{ id: string; title: Pair }[]>("/api/guide"), []);
  const current = doc || docs.data?.[0]?.id || "";
  const text = useLoad(() => (current ? api.get<{ markdown: string }>(`/api/guide/${encodeURIComponent(current)}${q({ lang: getLang() })}`) : Promise.resolve(null)), [current, lang]);
  return (
    <div className="page">
      <div className="page-head"><div className="grow"><h1>{t("Guide")}</h1><p>{t("How the analyzer works, what each part does, and how to write rules.")}</p></div></div>
      <div className="rule-layout" style={{ gridTemplateColumns: "240px 1fr" }}>
        <div className="card" style={{ position: "sticky", top: 0 }}>
          <ErrorBox error={docs.error} onRetry={docs.reload} />
          {(docs.data || []).map((item) => (
            <div key={item.id} className={`rule-item ${item.id === current ? "selected" : ""}`} onClick={() => go(`guide/${item.id}`)}>{pick(item.title)}</div>
          ))}
        </div>
        <div className="card card-pad">
          {text.loading && !text.data ? <Loading /> : text.error ? <ErrorBox error={text.error} onRetry={text.reload} /> : <Markdown text={text.data?.markdown || ""} />}
        </div>
      </div>
    </div>
  );
}
