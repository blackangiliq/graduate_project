import { useState } from "react";
import { download } from "../../api";
import { Icon } from "../../icons";
import { t } from "../../i18n";
import { useApp } from "../../store";
import type { Summary } from "../../types";
import { Button } from "../../ui";

const FORMATS = [
  { id: "html", name: "HTML", text: "A readable report for people: every finding with its code, explanation and fix." },
  { id: "pdf", name: "PDF", text: "The same report as a PDF document to share or print." },
  { id: "sarif", name: "SARIF", text: "For GitHub code scanning, VS Code and other tools that read SARIF 2.1.0." },
  { id: "json", name: "JSON", text: "Every field of the scan, for scripts and other programs." },
];

export function ReportsView({ sid, summary }: { sid: string; summary: Summary }) {
  const { toast } = useApp();
  const [busy, setBusy] = useState("");
  const name = (summary.target_name || "scan").replace(/[^\w.-]+/g, "_");
  async function get(format: string) {
    setBusy(format);
    try {
      await download(`/api/scans/${sid}/report/${format}`, `${name}-report.${format}`);
    } catch (error) {
      toast((error as Error).message, "bad");
    } finally {
      setBusy("");
    }
  }
  return (
    <div className="grid-2">
      {FORMATS.map((format) => (
        <div key={format.id} className="card card-pad row-nowrap" style={{ alignItems: "flex-start", gap: 14 }}>
          <Icon name="file" size={28} />
          <div className="grow">
            <h3>{format.name}</h3>
            <p className="small dim">{t(format.text)}</p>
            <Button kind={format.id === "html" ? "primary" : ""} icon="download" busy={busy === format.id} onClick={() => get(format.id)}>{t("Download")}</Button>
          </div>
        </div>
      ))}
    </div>
  );
}
