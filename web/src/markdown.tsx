// A small Markdown renderer for the guide documents. It builds React elements (never
// raw HTML), so a document cannot inject markup. Links open in a new tab; images are
// served by the analyzer (/api/images/<name>).
import type { ReactNode } from "react";

function imageSrc(src: string): string | null {
  const name = src.replace(/\\/g, "/").split("/").pop() || "";
  return /^[A-Za-z0-9._-]+\.(png|svg|jpg|jpeg|gif|webp)$/i.test(name) ? `/api/images/${name}` : null;
}

function safeHref(href: string): string | null {
  if (/^https?:\/\//i.test(href)) return href;
  if (href.startsWith("#")) return href;
  return null;
}

let keyCounter = 0;
const k = () => `md${keyCounter++}`;

export function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const pattern = /(`[^`]+`)|(!\[[^\]]*\]\([^)]+\))|(\[[^\]]+\]\([^)]+\))|(\*\*[^*]+\*\*)|(__[^_]+__)|(\*[^*\s][^*]*\*)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text))) {
    if (match.index > last) out.push(text.slice(last, match.index));
    const token = match[0];
    if (token.startsWith("`")) out.push(<code key={k()}>{token.slice(1, -1)}</code>);
    else if (token.startsWith("![")) {
      const m = /!\[([^\]]*)\]\(([^)\s]+)[^)]*\)/.exec(token);
      const src = m ? imageSrc(m[2]) : null;
      out.push(src ? <img key={k()} src={src} alt={m![1]} loading="lazy" /> : m?.[1] || "");
    } else if (token.startsWith("[")) {
      const m = /\[([^\]]+)\]\(([^)\s]+)[^)]*\)/.exec(token);
      const href = m ? safeHref(m[2]) : null;
      out.push(href ? <a key={k()} href={href} target={href.startsWith("#") ? undefined : "_blank"} rel="noreferrer noopener">{inline(m![1])}</a> : inline(m?.[1] || token));
    } else if (token.startsWith("**") || token.startsWith("__")) out.push(<strong key={k()}>{inline(token.slice(2, -2))}</strong>);
    else out.push(<em key={k()}>{inline(token.slice(1, -1))}</em>);
    last = match.index + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function table(lines: string[]): ReactNode {
  const cells = (line: string) => line.replace(/^\s*\|/, "").replace(/\|\s*$/, "").split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
  const head = cells(lines[0]);
  const body = lines.slice(2).map(cells);
  return (
    <table key={k()}>
      <thead><tr>{head.map((c) => <th key={k()}>{inline(c)}</th>)}</tr></thead>
      <tbody>{body.map((row) => <tr key={k()}>{row.map((c) => <td key={k()}>{inline(c)}</td>)}</tr>)}</tbody>
    </table>
  );
}

function list(lines: string[]): ReactNode {
  const ordered = /^\s*\d+[.)]\s/.test(lines[0]);
  const items: { text: string; sub: string[] }[] = [];
  const indent = (lines[0].match(/^\s*/) || [""])[0].length;
  for (const line of lines) {
    const lead = (line.match(/^\s*/) || [""])[0].length;
    const bullet = /^\s*(?:[-*+]|\d+[.)])\s+(.*)$/.exec(line);
    if (bullet && lead <= indent + 1) items.push({ text: bullet[1], sub: [] });
    else if (items.length) items[items.length - 1].sub.push(line);
  }
  const children = items.map((item) => (
    <li key={k()}>{inline(item.text)}{item.sub.some((s) => /^\s*(?:[-*+]|\d+[.)])\s/.test(s)) ? list(item.sub.filter((s) => s.trim())) : item.sub.length ? <> {inline(item.sub.join(" ").trim())}</> : null}</li>
  ));
  return ordered ? <ol key={k()}>{children}</ol> : <ul key={k()}>{children}</ul>;
}

export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    const fence = /^\s*(```|~~~)/.exec(line);
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence[1])) body.push(lines[i++]);
      i++;
      blocks.push(<pre key={k()}><code>{body.join("\n")}</code></pre>);
      continue;
    }
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      const level = Math.min(heading[1].length, 4);
      const content = inline(heading[2].replace(/#+\s*$/, ""));
      const id = heading[2].toLowerCase().replace(/[^\w؀-ۿ]+/g, "-");
      blocks.push(level === 1 ? <h1 key={k()} id={id}>{content}</h1> : level === 2 ? <h2 key={k()} id={id}>{content}</h2> : <h3 key={k()} id={id}>{content}</h3>);
      i++;
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
      const rows: string[] = [];
      while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(lines[i++]);
      blocks.push(table(rows));
      continue;
    }
    if (/^\s*(?:[-*+]|\d+[.)])\s+/.test(line)) {
      const rows: string[] = [];
      while (i < lines.length && (lines[i].trim() === "" ? /^\s+(?:[-*+]|\d+[.)])\s|^\s*(?:[-*+]|\d+[.)])\s/.test(lines[i + 1] || "") : /^\s*(?:[-*+]|\d+[.)])\s+|^\s{2,}\S/.test(lines[i]))) {
        if (lines[i].trim()) rows.push(lines[i]);
        i++;
      }
      blocks.push(list(rows));
      continue;
    }
    if (/^\s*>/.test(line)) {
      const rows: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) rows.push(lines[i++].replace(/^\s*>\s?/, ""));
      blocks.push(<blockquote key={k()}>{inline(rows.join(" "))}</blockquote>);
      continue;
    }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) { blocks.push(<hr key={k()} />); i++; continue; }
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,6}\s|\s*```|\s*~~~|\s*\|.*\|\s*$|\s*(?:[-*+]|\d+[.)])\s|\s*>)/.test(lines[i])) para.push(lines[i++].trim());
    if (!para.length) { para.push(lines[i].trim()); i++; }
    blocks.push(<p key={k()}>{inline(para.join(" "))}</p>);
  }
  return <div className="md">{blocks}</div>;
}
