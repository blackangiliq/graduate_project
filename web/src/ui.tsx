// Small building blocks shared by every page.
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Icon } from "./icons";
import { pick, SEVERITY_LABEL, t } from "./i18n";
import type { Pair } from "./types";

export function Button(props: {
  children?: ReactNode; onClick?: (e: MouseEvent) => void; kind?: string; size?: "sm" | "lg";
  icon?: string; disabled?: boolean; title?: string; type?: "button" | "submit"; busy?: boolean;
  className?: string; active?: boolean;
}) {
  const { children, onClick, kind = "", size, icon, disabled, title, type = "button", busy, className = "", active } = props;
  const classes = ["btn", kind, size || "", children ? "" : "icon", active ? "active" : "", className].filter(Boolean).join(" ");
  return (
    <button type={type} className={classes} onClick={onClick} disabled={disabled || busy} title={title} aria-label={title}>
      {busy ? <span className="spinner" /> : icon ? <Icon name={icon} size={size === "sm" ? 14 : 16} /> : null}
      {children}
    </button>
  );
}

export function Badge({ children, tone = "", title }: { children?: ReactNode; tone?: string; title?: string }) {
  return <span className={`badge ${tone}`} title={title}>{children}</span>;
}

export function SevBadge({ severity }: { severity: string }) {
  return <span className={`badge sev sev-${severity}`}>{pick(SEVERITY_LABEL[severity] || [severity, severity])}</span>;
}

export function Spinner({ large }: { large?: boolean }) {
  return <span className={`spinner ${large ? "lg" : ""}`} role="status" aria-label={t("Loading")} />;
}

export function Loading({ text }: { text?: string }) {
  return <div className="empty"><Spinner large /><p style={{ marginTop: 10 }}>{text || t("Loading…")}</p></div>;
}

export function Empty({ title, children, icon = "info" }: { title: string; children?: ReactNode; icon?: string }) {
  return (
    <div className="empty">
      <Icon name={icon} size={30} />
      <h3 style={{ marginTop: 8 }}>{title}</h3>
      {children}
    </div>
  );
}

export function Notice({ tone = "", children, icon }: { tone?: string; children?: ReactNode; icon?: string }) {
  const name = icon || (tone === "bad" ? "alert" : tone === "warn" ? "alert" : tone === "ok" ? "check" : "info");
  return (
    <div className={`notice ${tone}`} role={tone === "bad" ? "alert" : undefined}>
      <Icon name={name} size={17} />
      <div className="grow">{children}</div>
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <Notice tone="bad">
      <div className="row"><span className="grow break">{error}</span>{onRetry && <Button size="sm" onClick={onRetry} icon="refresh">{t("Retry")}</Button>}</div>
    </Notice>
  );
}

export function Switch({ checked, onChange, label, disabled, hint }: {
  checked: boolean; onChange: (value: boolean) => void; label?: ReactNode; disabled?: boolean; hint?: ReactNode;
}) {
  return (
    <label className="switch" title={typeof hint === "string" ? hint : undefined}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e: Event) => onChange((e.target as HTMLInputElement).checked)} />
      <span className="track" />
      {label && <span>{label}</span>}
    </label>
  );
}

export function Segmented<T extends string>({ value, options, onChange }: {
  value: T; options: { value: T; label: string }[]; onChange: (value: T) => void;
}) {
  return (
    <div className="seg" role="group">
      {options.map((option) => (
        <button key={option.value} type="button" className={option.value === value ? "on" : ""} aria-pressed={option.value === value} onClick={() => onChange(option.value)}>
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, tabs, onChange }: {
  value: T; tabs: { id: T; label: string; count?: number; icon?: string; hidden?: boolean }[]; onChange: (id: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.filter((tab) => !tab.hidden).map((tab) => (
        <button key={tab.id} role="tab" aria-selected={tab.id === value} className={`tab ${tab.id === value ? "active" : ""}`} onClick={() => onChange(tab.id)}>
          {tab.icon && <Icon name={tab.icon} size={15} />}
          {tab.label}
          {tab.count !== undefined && <span className="count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

function useEscape(onClose: () => void) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
}

export function Modal({ title, children, footer, onClose, wide }: {
  title: ReactNode; children?: ReactNode; footer?: ReactNode; onClose: () => void; wide?: boolean;
}) {
  useEscape(onClose);
  return (
    <div className="backdrop" onMouseDown={(e: MouseEvent) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal="true">
        <div className="modal-head"><h2>{title}</h2><Button kind="ghost" size="sm" icon="x" title={t("Close")} onClick={onClose} /></div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function Drawer({ title, children, onClose, wide, actions }: {
  title: ReactNode; children?: ReactNode; onClose: () => void; wide?: boolean; actions?: ReactNode;
}) {
  useEscape(onClose);
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className={`drawer ${wide ? "wide" : ""}`} role="dialog" aria-modal="true">
        <div className="drawer-head"><h2>{title}</h2>{actions}<Button kind="ghost" size="sm" icon="x" title={t("Close")} onClick={onClose} /></div>
        <div className="drawer-body">{children}</div>
      </aside>
    </>
  );
}

export function Confirm({ title, children, confirm, danger, onConfirm, onClose, busy }: {
  title: string; children?: ReactNode; confirm: string; danger?: boolean; onConfirm: () => void; onClose: () => void; busy?: boolean;
}) {
  return (
    <Modal title={title} onClose={onClose} footer={<>
      <Button onClick={onClose}>{t("Cancel")}</Button>
      <Button kind={danger ? "danger" : "primary"} onClick={onConfirm} busy={busy}>{confirm}</Button>
    </>}>
      {children}
    </Modal>
  );
}

export function Field({ label, hint, error, children, htmlFor }: {
  label?: ReactNode; hint?: ReactNode; error?: string; children?: ReactNode; htmlFor?: string;
}) {
  return (
    <div className={`field ${error ? "error" : ""}`}>
      {label && <label htmlFor={htmlFor}>{label}</label>}
      {children}
      {error ? <span className="err">{error}</span> : hint ? <span className="hint">{hint}</span> : null}
    </div>
  );
}

export function GradeRing({ grade, score }: { grade: string; score: number }) {
  const value = Math.max(0, Math.min(100, score));
  const color = value >= 80 ? "var(--ok)" : value >= 60 ? "var(--sev-medium)" : value >= 40 ? "var(--sev-high)" : "var(--sev-critical)";
  const circumference = 2 * Math.PI * 34;
  return (
    <div className="grade-ring" title={t("Security score {0} of 100", value)}>
      <svg viewBox="0 0 80 80" aria-hidden="true">
        <circle cx="40" cy="40" r="34" fill="none" stroke="var(--surface-3)" strokeWidth="8" />
        <circle cx="40" cy="40" r="34" fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={`${(value / 100) * circumference} ${circumference}`} />
      </svg>
      <div className="label"><span className="grade" style={{ color }}>{grade}</span><span className="score">{value}/100</span></div>
    </div>
  );
}

export function Bar({ value, max, color }: { value: number; max: number; color?: string }) {
  const width = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  return <div className="bar"><div style={{ width: `${width}%`, background: color }} /></div>;
}

/** Source lines with line numbers; `highlight` is an inclusive line range. */
export function CodeView({ lines, start = 1, highlight, column, file, maxHeight = 420, actions }: {
  lines: string[]; start?: number; highlight?: [number, number]; column?: [number, number];
  file?: string; maxHeight?: number; actions?: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const row = ref.current?.querySelector("tr.hl") as HTMLElement | null;
    if (row && ref.current) ref.current.scrollTop = Math.max(0, row.offsetTop - 80);
  }, [lines, highlight]);
  return (
    <div>
      {file && <div className="code-head"><Icon name="file" size={13} /><span className="grow ellipsis">{file}</span>{actions}</div>}
      <div className="code" ref={ref} style={{ maxHeight }}>
        <table>
          <tbody>
            {lines.map((text, index) => {
              const number = start + index;
              const hl = highlight && number >= highlight[0] && number <= highlight[1];
              let content: ReactNode = text || " ";
              if (hl && column && column[0] > 0 && number === highlight![0]) {
                const from = column[0] - 1;
                const to = column[1] > column[0] ? column[1] - 1 : text.length;
                content = <>{text.slice(0, from)}<mark>{text.slice(from, to)}</mark>{text.slice(to)}</>;
              }
              return (
                <tr key={number} className={hl ? "hl" : ""}>
                  <td className="gutter">{number}</td>
                  <td className="src">{content}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button size="sm" kind="ghost" icon={done ? "check" : "copy"} title={t("Copy")} onClick={() => {
      navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }).catch(() => undefined);
    }}>{label}</Button>
  );
}

export function PairText({ value }: { value: Pair | string }) {
  return <>{pick(value)}</>;
}

/** A dropdown menu anchored to a button. */
export function MenuButton({ label, icon, items, size }: {
  label?: string; icon?: string; size?: "sm"; items: { label: string; icon?: string; onClick: () => void; hidden?: boolean }[];
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => { if (ref.current && !ref.current.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  return (
    <div ref={ref} style={{ position: "relative", display: "inline-block" }}>
      <Button size={size} icon={icon} onClick={() => setOpen(!open)} title={label}>{label}{label && <Icon name="chevronDown" size={13} />}</Button>
      {open && (
        <div className="menu" style={{ insetInlineEnd: 0, top: "calc(100% + 4px)" }}>
          {items.filter((item) => !item.hidden).map((item) => (
            <button key={item.label} onClick={() => { setOpen(false); item.onClick(); }}>
              {item.icon && <Icon name={item.icon} size={15} />}{item.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function useDebounced<T>(value: T, ms = 350): T {
  const [state, setState] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setState(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return state;
}

export function basename(path: string): string {
  const parts = path.replace(/\\/g, "/").split("/").filter(Boolean);
  return parts[parts.length - 1] || path;
}

/** A value placed inside a route part (#/results/h1/files/path=...): encoded twice,
 * because the route parts are decoded once before the part itself is split. */
export function routeValue(value: string): string {
  return encodeURIComponent(encodeURIComponent(value));
}
