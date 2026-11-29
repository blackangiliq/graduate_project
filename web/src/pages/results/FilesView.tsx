// The scanned files (and the files decoded from an app), with a viewer.
import { useEffect, useMemo, useState } from "react";
import { api, download, q } from "../../api";
import { LANGUAGE_NAMES, num, t } from "../../i18n";
import { useApp, useLoad } from "../../store";
import type { FileContent, FileInfo } from "../../types";
import { Badge, Button, CodeView, Empty, ErrorBox, Loading } from "../../ui";

const PAGE = 400;

function parse(item?: string): { path: string; line: number } {
  const out = { path: "", line: 0 };
  for (const part of (item || "").split("&")) {
    const [key, value] = part.split("=");
    if (key === "path") out.path = decodeURIComponent(value || "");
    if (key === "line") out.line = Number(value) || 0;
  }
  return out;
}

export function FilesView({ sid, item }: { sid: string; item?: string }) {
  const { toast } = useApp();
  const wanted = parse(item);
  const files = useLoad(() => api.get<{ files: FileInfo[] }>(`/api/scans/${sid}/files`), [sid]);
  const [text, setText] = useState("");
  const [onlyFindings, setOnlyFindings] = useState(false);
  const [path, setPath] = useState(wanted.path);
  const [line, setLine] = useState(wanted.line);
  const [content, setContent] = useState<FileContent | null>(null);
  const [error, setError] = useState("");

  useEffect(() => { if (wanted.path) { setPath(wanted.path); setLine(wanted.line); } }, [item]);

  useEffect(() => {
    if (!path) return;
    const start = line > 0 ? Math.max(1, line - 150) : 1;
    setError("");
    api.get<FileContent>(`/api/scans/${sid}/files/content${q({ path, start, end: start + PAGE - 1 })}`)
      .then(setContent).catch((e: Error) => { setContent(null); setError(e.message); });
  }, [sid, path, line]);

  const shown = useMemo(() => {
    const needle = text.trim().toLowerCase();
    return (files.data?.files || []).filter((f) => (!needle || f.path.toLowerCase().includes(needle)) && (!onlyFindings || f.findings > 0));
  }, [files.data, text, onlyFindings]);

  function page(delta: number) {
    if (!content) return;
    const start = Math.max(1, Math.min(content.total, content.start + delta * PAGE));
    api.get<FileContent>(`/api/scans/${sid}/files/content${q({ path, start, end: start + PAGE - 1 })}`).then(setContent).catch((e: Error) => setError(e.message));
  }

  if (files.loading && !files.data) return <Loading />;
  if (files.error) return <ErrorBox error={files.error} onRetry={files.reload} />;

  return (
    <div className="split">
      <div className="card split-list">
        <div className="filters">
          <input className="input" style={{ flex: 1 }} placeholder={t("Filter files…")} value={text} onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
          <button className={`chip clickable ${onlyFindings ? "on" : ""}`} onClick={() => setOnlyFindings(!onlyFindings)}>{t("With findings")}</button>
          <div className="tiny muted" style={{ width: "100%" }}>{t("{0} files", num(shown.length))}</div>
        </div>
        {shown.slice(0, 1500).map((file) => (
          <div key={file.path} className={`finding-row ${file.path === path ? "selected" : ""}`} onClick={() => { setPath(file.path); setLine(0); }}>
            <div className="grow">
              <div className="where ellipsis" style={{ color: "var(--text)", fontSize: 13 }}>{file.path}</div>
              <div className="row tiny muted" style={{ gap: 6 }}>
                <span>{LANGUAGE_NAMES[file.language] || file.language}</span>·<span>{t("{0} lines", num(file.lines))}</span>
                {file.origin && <Badge>{file.origin}</Badge>}
              </div>
            </div>
            {file.findings > 0 && <Badge tone="bad">{file.findings}</Badge>}
          </div>
        ))}
        {!shown.length && <Empty title={t("No files")} />}
      </div>
      <div>
        <ErrorBox error={error} />
        {content ? (
          <div className="stack-8">
            <CodeView file={content.path} lines={content.lines} start={content.start} highlight={line ? [line, line] : undefined} maxHeight={640}
              actions={<Button size="sm" kind="ghost" icon="download" title={t("Download")} onClick={() => download(`/api/scans/${sid}/files/content${q({ path, download: 1 })}`, path.split("/").pop() || "file.txt").catch((e: Error) => toast(e.message, "bad"))} />} />
            <div className="row small muted">
              <span>{t("Lines {0}–{1} of {2}", content.start, content.start + content.lines.length - 1, content.total)}</span>
              <span className="spacer" />
              <Button size="sm" disabled={content.start <= 1} onClick={() => page(-1)}>{t("Previous")}</Button>
              <Button size="sm" disabled={content.start + content.lines.length > content.total} onClick={() => page(1)}>{t("Next")}</Button>
            </div>
          </div>
        ) : !error && <Empty title={t("Choose a file")} icon="file" />}
      </div>
    </div>
  );
}
