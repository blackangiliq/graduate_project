// The keys of a scan: what each one is, the rules that found it, where it is, how dangerous
// it is (score, level, the damage it allows) and the result of its live test, kept with the
// scan. A row opens to show the full assessment and the evidence of the test.
import { useState } from "react";
import { Icon } from "../../icons";
import { getLang, num, pick, SEVERITY_LABEL, t, when } from "../../i18n";
import { useApp } from "../../store";
import type { InventoryKey, KeyAssessment, KeyCheck } from "../../types";
import { Badge, Bar } from "../../ui";

const STATUS_TONE: Record<string, string> = { valid: "bad", restricted: "warn", invalid: "ok", error: "warn", not_testable: "", untested: "" };
const STATUS_TEXT: Record<string, string> = {
  valid: "Works (exposed)", restricted: "Works, restricted", invalid: "Rejected", error: "Could not test",
  not_testable: "Assessed, no live test", untested: "Not tested yet",
};
const CATEGORY_TEXT: Record<string, string> = {
  ai: "AI model", code: "Code & packages", cloud: "Cloud", payment: "Payment", messaging: "Messaging",
  email: "E-mail", maps: "Maps", data: "Data", monitoring: "Monitoring", google: "Google",
  private_key: "Private key", password: "Password", jwt: "Token (JWT)", crypto: "Encryption key",
  signing: "App signing", generic: "Unknown service",
};
const LEVEL_COLOR: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)",
  low: "var(--sev-low)", info: "var(--sev-info)",
};

const pair = (value?: string[] | null) => (value ? pick([value[0] || "", value[1] || value[0] || ""]) : "");

export function DangerCell({ assessment }: { assessment?: KeyAssessment }) {
  if (!assessment) return null;
  return (
    <div style={{ minWidth: 150 }}>
      <div className="row-nowrap" style={{ gap: 6 }}>
        <strong style={{ color: LEVEL_COLOR[assessment.level], fontSize: 15 }}>{num(assessment.danger, 1)}</strong>
        <span className="tiny muted">/10</span>
        <span className={`badge sev sev-${assessment.level}`}>{pick(SEVERITY_LABEL[assessment.level] || [assessment.level, assessment.level])}</span>
      </div>
      <Bar value={assessment.danger} max={10} color={LEVEL_COLOR[assessment.level]} />
      <div className="tiny muted break" style={{ marginTop: 3 }}>
        {assessment.damage.slice(0, 2).map((d) => pair(d).split(":")[0]).join(" · ")}
      </div>
    </div>
  );
}

export function KeysTable({ sid, keys, locations }: {
  sid: string; keys: InventoryKey[]; locations: (items: unknown) => JSX.Element | null;
}) {
  const { go } = useApp();
  const [open, setOpen] = useState<string | null>(null);
  const sorted = [...keys].sort((a, b) => (b.assessment?.danger || 0) - (a.assessment?.danger || 0));
  return (
    <div className="table-wrap">
      <table className="table">
        <thead><tr>
          <th>{t("Key")}</th><th>{t("Service")}</th><th>{t("Detected by")}</th><th>{t("Where")}</th>
          <th>{t("Danger")}</th><th>{t("Live test")}</th><th />
        </tr></thead>
        <tbody>
          {sorted.map((key) => {
            const a = key.assessment;
            const check = key.check as KeyCheck | null | undefined;
            const status = check?.status || "untested";
            const expanded = open === key.id;
            return [
                <tr key={key.id} className="clickable" onClick={() => setOpen(expanded ? null : key.id)}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{String(key.type || key.kind)}</div>
                    <code className="ltr small">{key.masked}</code>
                    {key.public ? <div><Badge tone="info">{t("public by design")}</Badge></div> : null}
                    {key.dismissed ? <div><Badge>{t("dismissed")}</Badge></div> : null}
                  </td>
                  <td>
                    <div>{a?.provider_name || String(key.service || "")}</div>
                    {a?.category && <Badge tone="outline">{t(CATEGORY_TEXT[a.category] || a.category)}</Badge>}
                  </td>
                  <td onClick={(e: MouseEvent) => e.stopPropagation()}>
                    <div className="col" style={{ gap: 2 }}>
                      {(key.rules || []).slice(0, 4).map((rule) => (
                        <a key={rule} className="small ltr" style={{ cursor: "pointer" }} onClick={() => go(`rules/${encodeURIComponent(rule)}`)}>{rule}</a>
                      ))}
                      {(key.rules || []).length > 4 && <span className="tiny muted">{t("+{0} more", (key.rules || []).length - 4)}</span>}
                    </div>
                  </td>
                  <td onClick={(e: MouseEvent) => e.stopPropagation()}>{locations(key.locations)}</td>
                  <td><DangerCell assessment={a} /></td>
                  <td>
                    <Badge tone={STATUS_TONE[status] || ""}>{t(STATUS_TEXT[status] || status)}</Badge>
                    {check?.checked_at && <div className="tiny muted">{when(check.checked_at)}</div>}
                  </td>
                  <td><Icon name="chevronDown" size={15} /></td>
                </tr>,
                expanded ? (
                  <tr key={key.id + "-detail"}>
                    <td colSpan={7} style={{ background: "var(--surface-2)" }}>
                      <KeyDetail keyItem={key} sid={sid} />
                    </td>
                  </tr>
                ) : null,
            ];
          })}
        </tbody>
      </table>
    </div>
  );
}

function KeyDetail({ keyItem }: { keyItem: InventoryKey; sid: string }) {
  const a = keyItem.assessment;
  const check = keyItem.check as KeyCheck | null | undefined;
  const account = (check?.details as Record<string, unknown> | undefined)?.account as Record<string, unknown> | undefined;
  return (
    <div className="grid-2" style={{ alignItems: "start", padding: "6px 2px" }}>
      <div className="stack-8">
        {a && <>
          <div><strong>{t("What an attacker can do")}</strong><p className="small break" style={{ marginTop: 3 }}>{pair(a.impact)}</p></div>
          <div><strong>{t("Damage")}</strong>
            <ul className="small" style={{ margin: "3px 0 0", paddingInlineStart: 18 }}>
              {a.damage.map((d) => <li key={d[0]}>{pair(d)}</li>)}
            </ul>
          </div>
          <div><strong>{t("Why this danger")}</strong>
            <ul className="small" style={{ margin: "3px 0 0", paddingInlineStart: 18 }}>
              {a.reasons.map((r) => <li key={r[0]}>{pair(r)}</li>)}
            </ul>
          </div>
        </>}
        {keyItem.advice_text ? <div><strong>{t("What to do")}</strong><p className="small break" style={{ marginTop: 3 }}>{String(getLang() === "ar" && keyItem.advice_text_ar ? keyItem.advice_text_ar : keyItem.advice_text)}</p></div> : null}
      </div>
      <div className="stack-8">
        <div><strong>{t("Live test")}</strong>
          {check ? (
            <div className="small" style={{ marginTop: 3 }}>
              <div className="break">{check.summary}</div>
              {check.checked_at && <div className="tiny muted">{when(check.checked_at)}</div>}
              {account && Object.keys(account).length > 0 && (
                <dl className="kv tiny" style={{ marginTop: 6 }}>
                  {Object.entries(account).map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt>{k}</dt><dd className="ltr break">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></div>)}
                </dl>
              )}
            </div>
          ) : (
            <p className="small dim" style={{ marginTop: 3 }}>
              {a?.testable ? t("Press \"Test the keys\" to send one read-only request to the provider.") : pair(a?.no_check) || t("Assessed from what the key is and where it is.")}
            </p>
          )}
        </div>
        {a?.docs && <a className="small ltr" href={a.docs} target="_blank" rel="noreferrer noopener">{a.docs}</a>}
        {check?.details && Object.keys(check.details).length > 0 && (
          <details className="small"><summary className="dim" style={{ cursor: "pointer" }}>{t("Evidence of the test")}</summary>
            <pre className="block tiny" style={{ maxHeight: 220, marginTop: 4, direction: "ltr" }}>{JSON.stringify(check.details, null, 2)}</pre>
          </details>
        )}
      </div>
    </div>
  );
}
