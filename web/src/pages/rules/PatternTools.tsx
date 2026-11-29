// The pattern field with colours, snippets and a plain-language explanation; the regex
// help window; and the "build a pattern from an example line" helper.
import { useMemo, useRef, useState } from "react";
import { Icon } from "../../icons";
import { pick, t } from "../../i18n";
import { Badge, Button, Drawer, Modal, Notice } from "../../ui";
import { buildPattern, CHEAT_SHEET, lint, mergeQuantifiers, pieces, RECIPES, SNIPPETS, TIPS, tokenize, type Piece } from "./regex";

const KIND_CLASS: Record<string, string> = {
  group: "rx-group", close: "rx-group", class: "rx-class", quant: "rx-quant", escape: "rx-escape",
  anchor: "rx-anchor", alt: "rx-alt", dot: "rx-dot", error: "rx-error", literal: "",
};

export function PatternInput({ value, onChange, placeholder, label, compact, readOnly }: {
  value: string; onChange: (value: string) => void; placeholder?: string; label?: string; compact?: boolean; readOnly?: boolean;
}) {
  const area = useRef<HTMLTextAreaElement>(null);
  const layer = useRef<HTMLPreElement>(null);
  const [explain, setExplain] = useState(!compact && !readOnly);
  const tokens = useMemo(() => tokenize(value), [value]);
  const merged = useMemo(() => mergeQuantifiers(tokens), [tokens]);
  const warnings = useMemo(() => lint(value), [value]);
  const errors = tokens.filter((token) => token.kind === "error");

  function insert(text: string) {
    const el = area.current;
    if (!el) { onChange(value + text); return; }
    const start = el.selectionStart ?? value.length;
    const end = el.selectionEnd ?? value.length;
    const next = value.slice(0, start) + text + value.slice(end);
    onChange(next);
    requestAnimationFrame(() => {
      el.focus();
      const caret = start + text.length;
      el.setSelectionRange(caret, caret);
    });
  }

  return (
    <div className="stack-8">
      <div className="pattern-box">
        <pre className="layer" ref={layer} aria-hidden="true">
          {tokens.map((token, index) => <span key={index} className={KIND_CLASS[token.kind]}>{token.text}</span>)}
          {"\n"}
        </pre>
        <textarea
          ref={area}
          value={value}
          rows={compact ? 1 : 2}
          readOnly={readOnly}
          spellCheck={false}
          aria-label={label || t("Pattern")}
          placeholder={placeholder}
          onChange={(e: Event) => onChange((e.target as HTMLTextAreaElement).value.replace(/\n/g, ""))}
          onScroll={() => { if (layer.current && area.current) layer.current.scrollTop = area.current.scrollTop; }}
        />
      </div>
      {!readOnly && !compact && (
        <div className="palette" aria-label={t("Insert")}>
          {SNIPPETS.map((snippet) => (
            <button key={snippet.text} type="button" onClick={() => insert(snippet.text)} title={t("Insert {0}", snippet.text)}>
              <code>{snippet.text}</code><span>{pick(snippet.label)}</span>
            </button>
          ))}
        </div>
      )}
      {errors.length > 0 && <Notice tone="bad">{errors.map((e) => pick(e.explain)).join(" · ")}</Notice>}
      {warnings.map((warning, index) => <Notice key={index} tone="warn">{pick(warning)}</Notice>)}
      {value && (
        <div>
          <button type="button" className="btn ghost sm" onClick={() => setExplain(!explain)}>
            <Icon name="book" size={14} />{explain ? t("Hide the explanation") : t("Explain this pattern")}
          </button>
          {explain && (
            <div className="explain card card-pad" style={{ marginTop: 6, boxShadow: "none", maxHeight: 280, overflowY: "auto" }}>
              {merged.map((token, index) => (
                <div key={index} className="tok" style={{ paddingInlineStart: 6 + token.depth * 14 }}>
                  <code className={KIND_CLASS[token.kind]}>{token.text}</code>
                  <span>{pick(token.explain)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function RegexHelp({ onClose, onInsert, onRecipe }: {
  onClose: () => void; onInsert?: (text: string) => void; onRecipe?: (recipe: typeof RECIPES[number]) => void;
}) {
  const [text, setText] = useState("");
  const [tab, setTab] = useState<"syntax" | "recipes" | "tips">("syntax");
  const needle = text.trim().toLowerCase();
  const sheet = CHEAT_SHEET.map((cat) => ({
    ...cat,
    items: cat.items.filter((item) => !needle || `${item.syntax} ${item.meaning.join(" ")} ${item.example || ""}`.toLowerCase().includes(needle)),
  })).filter((cat) => cat.items.length);
  const recipes = RECIPES.filter((r) => !needle || `${r.title.join(" ")} ${r.pattern} ${r.languages.join(" ")}`.toLowerCase().includes(needle));

  return (
    <Drawer wide title={t("Regular expressions: help")} onClose={onClose}>
      <div className="stack-12">
        <p className="small dim">{t("A rule's pattern is a regular expression in Python syntax. It is matched against each line of code. Click a piece to insert it at the cursor.")}</p>
        <div className="row">
          <div className="seg">
            <button className={tab === "syntax" ? "on" : ""} onClick={() => setTab("syntax")}>{t("Syntax")}</button>
            <button className={tab === "recipes" ? "on" : ""} onClick={() => setTab("recipes")}>{t("Ready patterns")}</button>
            <button className={tab === "tips" ? "on" : ""} onClick={() => setTab("tips")}>{t("Good practice")}</button>
          </div>
          <input className="input grow" placeholder={t("Search the help…")} value={text} onChange={(e: Event) => setText((e.target as HTMLInputElement).value)} />
        </div>
        {tab === "syntax" && sheet.map((cat) => (
          <div key={cat.title[0]} className="cheat-cat">
            <h3>{pick(cat.title)}</h3>
            {cat.items.map((item) => (
              <div key={item.syntax} className="cheat">
                <code>{item.syntax}</code>
                <div>
                  <div>{pick(item.meaning)}</div>
                  {item.example && <div className="ex">{t("Example")}: <code>{item.example}</code>{item.matches ? <> → {item.matches}</> : null}</div>}
                </div>
                {onInsert && <Button size="sm" kind="ghost" icon="plus" title={t("Insert")} onClick={() => onInsert(item.example || item.syntax.split(/\s+/)[0])} />}
              </div>
            ))}
          </div>
        ))}
        {tab === "recipes" && recipes.map((recipe) => (
          <div key={recipe.pattern} className="card card-pad stack-8" style={{ boxShadow: "none" }}>
            <div className="row"><strong className="grow">{pick(recipe.title)}</strong>{recipe.cwe && <Badge tone="outline">{recipe.cwe}</Badge>}{recipe.languages.map((l) => <Badge key={l}>{l}</Badge>)}</div>
            <code className="ltr break" style={{ display: "block" }}>{recipe.pattern}</code>
            {recipe.vulnerable && <div className="small"><span style={{ color: "var(--bad)" }}>✗</span> <code className="ltr">{recipe.vulnerable}</code></div>}
            {recipe.safe && <div className="small"><span style={{ color: "var(--ok)" }}>✓</span> <code className="ltr">{recipe.safe}</code></div>}
            <div className="row">
              {onInsert && <Button size="sm" onClick={() => onInsert(recipe.pattern)}>{t("Insert the pattern")}</Button>}
              {onRecipe && <Button size="sm" kind="primary" onClick={() => onRecipe(recipe)}>{t("Start a rule from it")}</Button>}
            </div>
          </div>
        ))}
        {tab === "tips" && <ol className="stack-8" style={{ paddingInlineStart: 20, margin: 0 }}>{TIPS.map((tip) => <li key={tip[0]}>{pick(tip)}</li>)}</ol>}
      </div>
    </Drawer>
  );
}

export function ExampleBuilder({ onClose, onUse, initial = "" }: { onClose: () => void; onUse: (pattern: string, example: string) => void; initial?: string }) {
  const [line, setLine] = useState(initial);
  const [list, setList] = useState<Piece[]>(() => pieces(initial));
  const pattern = useMemo(() => buildPattern(list), [list]);

  function changeLine(next: string) {
    setLine(next);
    setList(pieces(next));
  }

  return (
    <Modal wide title={t("Build a pattern from an example")} onClose={onClose} footer={<>
      <Button onClick={onClose}>{t("Cancel")}</Button>
      <Button kind="primary" disabled={!pattern} onClick={() => onUse(pattern, line)}>{t("Use this pattern")}</Button>
    </>}>
      <div className="stack-12">
        <p className="small dim">{t("1. Paste one line of vulnerable code. 2. Click the parts that change from one place to another (names, values): they become \"anything like this\". Everything else must stay as it is.")}</p>
        <input className="input mono ltr" value={line} placeholder={'cursor.execute("SELECT * FROM users WHERE id=" + user_id)'} onChange={(e: Event) => changeLine((e.target as HTMLInputElement).value)} />
        {list.length > 0 && (
          <div className="token-pick">
            {list.map((piece, index) => piece.kind === "space"
              ? <button key={index} type="button" className="space" disabled>·</button>
              : <button key={index} type="button" className={piece.variable ? "var" : ""} title={piece.variable ? t("Variable: any value") : t("Fixed text")}
                onClick={() => setList(list.map((p, i) => (i === index ? { ...p, variable: !p.variable } : p)))}>{piece.text}</button>)}
          </div>
        )}
        <div className="small muted">{t("Yellow parts are variable. Spaces become \\s* (any spacing).")}</div>
        <PatternInput value={pattern} onChange={() => undefined} readOnly />
      </div>
    </Modal>
  );
}
