// The keys of a scan: what each one is, the rules that found it, where it is, how dangerous
// it is (score, level, the damage it allows) and the result of its live test, kept with the
// scan. A row opens to show the full assessment and the evidence of the test.
import { useId, useState } from "react";
import { Icon } from "../../icons";
import { getLang, num, pick, SEVERITY_LABEL, t, when } from "../../i18n";
import { useApp } from "../../store";
import type { CheckCounts as CheckCountsData, InventoryKey, KeyAssessment, KeyCheck, KeyProbe } from "../../types";
import { Badge, Bar, Button, CopyButton } from "../../ui";

const STATUS_TONE: Record<string, string> = { valid: "info", restricted: "warn", invalid: "", error: "warn", public_only: "info", not_testable: "", untested: "" };
const STATUS_TEXT: Record<string, string> = {
  valid: "Operation accepted", restricted: "Request denied", invalid: "Credential rejected", error: "Inconclusive", public_only: "Public metadata only",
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

const COUNT_LABELS: [keyof CheckCountsData, string][] = [
  ["attempted", "Requests attempted"], ["succeeded", "Operations accepted"], ["denied", "Requests denied"],
  ["invalid", "Credentials rejected"], ["inconclusive", "Inconclusive"], ["not_tested", "Not attempted"],
];
const PROBE_TEXT: Record<KeyProbe["outcome"], string> = {
  succeeded: "Operation accepted", denied: "Request denied", invalid: "Credential rejected",
  inconclusive: "Inconclusive", not_tested: "Not attempted",
};

export function CheckCounts({ counts }: { counts?: CheckCountsData }) {
  if (!counts) return null;
  return <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
    {COUNT_LABELS.map(([key, label]) => <Badge key={key} tone="outline">{t(label)}: <strong>{num(counts[key] || 0)}</strong></Badge>)}
  </div>;
}

export function ProbeTable({ probes }: { probes?: KeyProbe[] }) {
  if (!probes?.length) return null;
  return <div className="table-wrap">
    <table className="table small probe-table">
      <colgroup><col style={{ width: "14%" }} /><col style={{ width: "29%" }} /><col style={{ width: "8%" }} /><col style={{ width: "18%" }} /><col style={{ width: "31%" }} /></colgroup>
      <thead><tr><th>{t("Service")}</th><th>{t("Operation and endpoint")}</th><th>HTTP</th><th>{t("Test result")}</th><th>{t("Explanation")}</th></tr></thead>
      <tbody>{probes.map((probe, index) => <tr key={index}>
        <td>{probe.service}</td>
        <td><div>{probe.operation}</div><code className="ltr tiny break" style={{ display: "block", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{probe.endpoint}</code></td>
        <td>{probe.http_status ?? "—"}{!probe.attempted && <div className="tiny muted">{t("Not sent")}</div>}</td>
        <td><Badge tone={probe.outcome === "denied" || probe.outcome === "inconclusive" ? "warn" : probe.outcome === "succeeded" ? "info" : ""}>{t(PROBE_TEXT[probe.outcome] || probe.outcome)}</Badge></td>
        <td className="break">{probe.reason || "—"}{probe.interpretation && <p className="tiny dim" style={{ marginTop: 4 }}>{probe.interpretation}</p>}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

export function DangerCell({ assessment }: { assessment?: KeyAssessment }) {
  if (!assessment) return null;
  return (
    <div style={{ minWidth: 0 }}>
      <div className="row" style={{ gap: 6 }}>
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

export function KeysTable({ keys, locations, enabled, busy, onTest }: {
  keys: InventoryKey[]; locations: (items: unknown) => JSX.Element | null;
  enabled: boolean; busy: boolean; onTest: (key: InventoryKey) => void;
}) {
  const { go } = useApp();
  const detailPrefix = useId();
  const [open, setOpen] = useState<string | null>(null);
  const sorted = [...keys].sort((a, b) => (b.assessment?.danger || 0) - (a.assessment?.danger || 0));
  return (
    <div className="table-wrap">
      <table className="table key-table">
        <colgroup>
          <col style={{ width: "24%" }} /><col style={{ width: "10%" }} /><col style={{ width: "12%" }} />
          <col style={{ width: "17%" }} /><col style={{ width: "13%" }} /><col style={{ width: "19%" }} /><col style={{ width: "5%" }} />
        </colgroup>
        <thead><tr>
          <th>{t("Key")}</th><th>{t("Service")}</th><th>{t("Detected by")}</th><th>{t("Where")}</th>
          <th>{t("Danger")}</th><th>{t("Live test")}</th><th aria-label={t("Details")} />
        </tr></thead>
        <tbody>
          {sorted.map((key) => {
            const a = key.assessment;
            const check = key.check as KeyCheck | null | undefined;
            const status = check?.status || "untested";
            const expanded = open === key.id;
            const detailId = `${detailPrefix}-${key.id}`;
            return [
                <tr key={key.id} className="clickable" onClick={() => setOpen(expanded ? null : key.id)}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{String(key.type || key.kind)}</div>
                    <div onClick={(e: MouseEvent) => e.stopPropagation()} style={{ minWidth: 0 }}>
                      <code className="ltr small" style={{ display: "block", whiteSpace: "pre-wrap", overflowWrap: "anywhere", userSelect: "text" }}>{key.value_available ? key.value : key.masked}</code>
                      {key.value_available && key.value ? <CopyButton text={key.value} label={t("Copy full value")} /> : <div className="tiny muted">{t("Original value is unavailable in this view.")}</div>}
                    </div>
                    {key.public ? <div><Badge tone="info">{key.advice === "public_sdk" ? t("Public SDK key") : t("public by design")}</Badge></div> : null}
                    {key.dismissed ? <div><Badge>{t("dismissed")}</Badge></div> : null}
                  </td>
                  <td>
                    <div>{a?.provider_name || String(key.service || "")}</div>
                    {a?.category && <Badge tone="outline">{t(CATEGORY_TEXT[a.category] || a.category)}</Badge>}
                  </td>
                  <td onClick={(e: MouseEvent) => e.stopPropagation()}>
                    <div className="col" style={{ gap: 2 }}>
                      {(key.rules || []).slice(0, 4).map((rule) => (
                        <a key={rule} className="small ltr break" style={{ cursor: "pointer" }} onClick={() => go(`rules/${encodeURIComponent(rule)}`)}>{rule}</a>
                      ))}
                      {(key.rules || []).length > 4 && <span className="tiny muted">{t("+{0} more", (key.rules || []).length - 4)}</span>}
                    </div>
                  </td>
                  <td onClick={(e: MouseEvent) => e.stopPropagation()}>
                    <div style={{ minWidth: 0, maxWidth: "100%" }} title={key.locations.map((place) => `${place.file}:${place.line}`).join("\n")}>
                      {locations(key.locations)}
                    </div>
                  </td>
                  <td><DangerCell assessment={a} /></td>
                  <td>
                    <Badge tone={STATUS_TONE[status] || ""}>{t(STATUS_TEXT[status] || status)}</Badge>
                    {check?.checked_at && <div className="tiny muted">{when(check.checked_at)}</div>}
                    <div style={{ marginTop: 6 }} onClick={(e: MouseEvent) => e.stopPropagation()}>
                      <Button size="sm" icon="key" disabled={!enabled || busy || !!key.dismissed} onClick={() => onTest(key)}>{check ? t("Recheck key") : t("Check key")}</Button>
                    </div>
                  </td>
                  <td>
                    <button type="button" className="btn ghost sm icon key-details-toggle"
                      aria-label={`${t("Details")}: ${String(key.type || key.kind)}`} title={t("Details")}
                      aria-expanded={expanded} aria-controls={expanded ? detailId : undefined}
                      onClick={(event: MouseEvent) => { event.stopPropagation(); setOpen(expanded ? null : key.id); }}>
                      <Icon name="chevronDown" size={15} />
                    </button>
                  </td>
                </tr>,
                check ? (
                  <tr key={key.id + "-results"}>
                    <td colSpan={7} style={{ background: "var(--surface-2)" }}>
                      <KeyCheckResult check={check} />
                    </td>
                  </tr>
                ) : null,
                expanded ? (
                  <tr key={key.id + "-detail"} id={detailId}>
                    <td colSpan={7} style={{ background: "var(--surface-2)" }}>
                      <KeyDetail keyItem={key} />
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

export function KeyCheckResult({ check }: { check: KeyCheck }) {
  return <div className="stack-8" style={{ padding: "6px 2px" }}>
    <strong>{t("Service checks for this key")}</strong>
    {check.summary && <div className="small break">{check.summary}</div>}
    <CheckCounts counts={check.counts} />
    <ProbeTable probes={check.probes} />
    {check.status === "public_only" && <p className="small dim">{t("Only public configuration or metadata was returned. This does not demonstrate access to private data or a privileged operation.")}</p>}
  </div>;
}

function KeyDetail({ keyItem }: { keyItem: InventoryKey }) {
  const a = keyItem.assessment;
  const check = keyItem.check as KeyCheck | null | undefined;
  const account = (check?.details as Record<string, unknown> | undefined)?.account as Record<string, unknown> | undefined;
  const provenance = keyItem.provenance;
  const sourceUrl = provenance?.source && /^https?:\/\//i.test(provenance.source) ? provenance.source : null;
  const advice = !provenance && (keyItem.public || check?.status === "public_only")
    ? t("For public configuration keys, verify application and API restrictions and backend authorization. Public visibility alone does not require rotation.")
    : String(getLang() === "ar" && keyItem.advice_text_ar ? keyItem.advice_text_ar : keyItem.advice_text || "");
  return (
    <div className="stack-12" style={{ padding: "6px 2px" }}>
      {provenance && <div className="card card-pad stack-8">
        <strong>{t("Public SDK provenance")}</strong>
        <div><Badge tone="info">{keyItem.advice === "public_sdk" ? t("SDK client initialization") : t("Public SDK test fixture")}</Badge></div>
        <dl className="kv small">
          {provenance.library && <><dt>{t("Library")}</dt><dd>{provenance.library}</dd></>}
          {provenance.symbol && <><dt>{t("Symbol")}</dt><dd className="ltr break mono">{provenance.symbol}</dd></>}
          {provenance.source && <><dt>{t("Source")}</dt><dd className="ltr break">{sourceUrl ? <a href={sourceUrl} target="_blank" rel="noreferrer noopener">{provenance.source}</a> : provenance.source}</dd></>}
          {provenance.commit && <><dt>{t("Source revision")}</dt><dd className="ltr break mono">{provenance.commit}</dd></>}
          {provenance.sha256 && <><dt>SHA-256</dt><dd className="ltr break mono">{provenance.sha256}</dd></>}
        </dl>
      </div>}
      <div className="grid-2" style={{ alignItems: "start" }}>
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
        {advice ? <div><strong>{t("What to do")}</strong><p className="small break" style={{ marginTop: 3 }}>{advice}</p></div> : null}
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
              {a?.testable ? t("Choose Check key to run the supported read-only service checks. Each operation gets a separate result.") : pair(a?.no_check) || t("Assessed from what the key is and where it is.")}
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
    </div>
  );
}
