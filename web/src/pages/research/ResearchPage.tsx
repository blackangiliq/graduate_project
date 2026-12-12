import { useRef, useState } from "react";
import { saveText } from "../../api";
import { getLang, num, pick } from "../../i18n";
import { Icon } from "../../icons";
import { Button } from "../../ui";
import { experimentsCsv, measures, parseQuality, ratio } from "./metrics";
import type { Experiment, Quality } from "./metrics";
import snapshot from "./snapshot.json";
import typescript from "./typescript.json";
import "./research.css";

const datasets = [...new Set(snapshot.experiments.map((r) => r.dataset))];

function percent(value: number | null) {
  return value === null ? "—" : num(value * 100, 1) + (getLang() === "ar" ? "٪" : "%");
}

function Bar({ value }: { value: number | null }) {
  return <div className="rs-track" aria-hidden="true"><div style={{ width: (value ?? 0) * 100 + "%" }} /></div>;
}

function runLabel(r: Experiment) {
  if (r.version === null) return pick(["Version unrecorded", "الإصدار غير مسجّل"]);
  const version = "v" + r.version;
  return r.cohort === "held_out" ? version + pick([" · Held out", " · عيّنة محجوزة"]) : version;
}

function Matrix({ r }: { r: Experiment }) {
  const cells = [
    [r.tp, "TP", pick(["True positives", "إيجابيات صحيحة"])],
    [r.fn, "FN", pick(["False negatives", "سلبيات خاطئة"])],
    [r.fp, "FP", pick(["False positives", "إيجابيات خاطئة"])],
    [r.tn, "TN", pick(["True negatives", "سلبيات صحيحة"])],
  ] as const;
  return (
    <section className="card rs-panel">
      <h2>{pick(["Confusion matrix", "مصفوفة الالتباس"])}</h2>
      <table className="rs-matrix">
        <thead><tr>
          <th scope="col">{pick(["Actual", "الحالة الفعلية"])}</th>
          <th scope="col">{pick(["Predicted +", "تنبّؤ موجب"])}</th>
          <th scope="col">{pick(["Predicted −", "تنبّؤ سالب"])}</th>
        </tr></thead>
        <tbody>{[0, 1].map((row) => (
          <tr key={row}>
            <th scope="row">{row === 0 ? pick(["Positive", "موجبة"]) : pick(["Negative", "سالبة"])}</th>
            {cells.slice(row * 2, row * 2 + 2).map(([count, code, label]) => (
              <td key={code} className={count === null ? "missing" : code.startsWith("T") ? "right" : "wrong"}>
                <span>{label} <bdi>{code}</bdi></span>
                <strong>{count === null ? "—" : num(count)}</strong>
              </td>
            ))}
          </tr>
        ))}</tbody>
      </table>
    </section>
  );
}

function Comparison({ rows }: { rows: Experiment[] }) {
  const [current, baseline] = rows.filter((r) => r.cohort === "all");
  const metrics = [
    ["precision", pick(["Precision", "الدقّة الإيجابية"])],
    ["recall", pick(["Recall", "الاسترجاع"])],
    ["f1", "F1"],
    ["fpr", pick(["False positive rate", "معدّل الإيجابيات الخاطئة"])],
  ] as const;
  return (
    <section className="card rs-panel">
      <div className="row">
        <h2 className="grow">{pick(["Full sample comparison", "مقارنة العيّنة الكاملة"])}</h2>
        {[baseline, current].map((r, i) => (
          <span key={i} className={"rs-legend " + (i ? "" : "baseline")} dir="ltr">v{r.version}</span>
        ))}
      </div>
      {metrics.map(([key, label]) => (
        <div key={key} className="rs-pair">
          <span>{label}</span>
          {[baseline, current].map((r, i) => {
            const value = measures(r)[key];
            return <div key={i} className={i ? "" : "baseline"}>
              <Bar value={value} /><span className="sr-only">v{r.version} </span>
              <bdi dir="ltr">{percent(value)}</bdi>
            </div>;
          })}
        </div>
      ))}
    </section>
  );
}

function ScopeNote({ r }: { r: Experiment }) {
  if (r.cohort === "internal") return (
    <section className="card rs-panel rs-explainer">
      <h2>{pick(["What was measured?", "ماذا قِيس في التجربة؟"])}</h2>
      <div>
        <strong>{num(r.tp)}{pick([" of ", " من "])}{num(r.tp + r.fn)}</strong>
        <p>{pick(["Labelled positives correctly classified", "حالات موجبة مصنّفة بصورة صحيحة من مجموع الحالات الموجبة"])}</p>
        <Bar value={measures(r).recall} />
      </div>
      <p>{pick(["These samples were written with the project. There is no count of true negatives, so the false positive rate is unknown.",
        "أُعدّت هذه العيّنات أثناء تطوير المشروع. لم يُسجّل عدد السلبيات الصحيحة، لذلك لا يمكن حساب معدّل الإيجابيات الخاطئة."])}</p>
    </section>
  );
  return (
    <section className="card rs-panel rs-explainer">
      <h2>{pick(["Held-out sample", "العيّنة المحجوزة"])}</h2>
      <div>
        <p>{pick(["Actual positive cases", "الحالات الموجبة فعليًا"])} · <b>{num(r.tp + r.fn)}</b></p>
        <p>{pick(["Actual negative cases", "الحالات السالبة فعليًا"])} · <b>{num(r.fp + (r.tn ?? 0))}</b></p>
      </div>
      <p>{pick(["The even-numbered cases were reserved for evaluation. They share templates with the development cases, so this sample has limited independence.",
        "خُصّصت الحالات ذات الأرقام الزوجية للتقييم. تشترك هذه الحالات مع عيّنة التطوير في قوالب الإنشاء، ما يحدّ من استقلاليتها."])}</p>
    </section>
  );
}

function Results({ r, rows }: { r: Experiment; rows: Experiment[] }) {
  const m = measures(r);
  const metrics = [
    [pick(["Precision", "الدقّة الإيجابية"]), m.precision, "TP / (TP + FP)"],
    [pick(["Recall", "الاسترجاع"]), m.recall, "TP / (TP + FN)"],
    [pick(["F1 score", "درجة F1"]), m.f1, "2TP / (2TP + FP + FN)"],
    [pick(["False positive rate", "معدّل الإيجابيات الخاطئة"]), m.fpr, "FP / (FP + TN)"],
  ] as const;
  return <>
    <div className="rs-context" role="status">
      <strong dir="ltr">{r.revision ? "OWASP Benchmark · " : ""}{r.dataset}</strong>
      <bdi>{r.version ? "v" + r.version : runLabel(r)}</bdi>
      <span>{r.tn === null
        ? num(r.tp + r.fn) + pick([" labelled positives", " حالة موجبة معلّمة"])
        : num(r.tp + r.fp + r.fn + r.tn) + pick([" cases", " حالة"])}</span>
      <span className="rs-tag">{r.cohort === "internal" ? pick(["Internal sample", "عيّنة داخلية"])
        : r.cohort === "held_out" ? pick(["Held out", "عيّنة محجوزة"]) : pick(["Full sample", "العيّنة الكاملة"])}</span>
    </div>
    <div className="rs-figures">
      {metrics.map(([label, value, formula]) => (
        <div className="card" key={formula}>
          <span>{label}</span><strong dir="ltr">{percent(value)}</strong>
          <code dir="ltr">{value === null ? pick(["Unavailable", "غير متاح"]) : formula}</code>
        </div>
      ))}
    </div>
    <div className="rs-columns">
      <Matrix r={r} />
      {r.cohort === "all" ? <Comparison rows={rows} /> : <ScopeNote r={r} />}
    </div>
    <footer className="rs-source">
      <Icon name="book" size={18} />
      <div>
        <p>{r.cohort === "internal"
          ? pick(["This internal experiment cannot establish performance on new projects.", "نتيجة التجربة الداخلية لا تكفي لتقدير الأداء على مشاريع جديدة."])
          : pick(["Archived default runs. Rates use pooled counts. Some cases informed development of v1.3.0. These results apply only to the versions shown.",
            "هذه تجارب محفوظة بالإعداد الافتراضي. حُسبت النسب من مجموع الحالات. استُخدمت بعض الحالات في تطوير الإصدار 1.3.0، وتخصّ النتائج الإصدارات المعروضة فقط."])}</p>
        <div className="row">
          {[...new Set((r.cohort === "all" ? rows : [r]).map((row) => row.source))].map((file) =>
            <code key={file} dir="ltr">evaluation/{file}</code>)}
          {r.revision && <code dir="ltr">#{r.revision}</code>}
        </div>
      </div>
    </footer>
  </>;
}

function Maintenance({ report, imported, onImport }: {
  report: Quality; imported: boolean; onImport: (data: Quality | null) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(false);
  async function load(file: File) {
    setLoading(true);
    try {
      const parsed = file.size <= 16384 ? parseQuality(JSON.parse(await file.text())) : null;
      if (parsed) onImport(parsed);
      setError(!parsed);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }
  const isTS = report.schema === "typescript-maintainability/1";
  const language = isTS ? "TypeScript" : "Python";
  const figures = [
    [pick([language + " files", "ملفات " + language]), report.files],
    [pick(["Physical lines", "أسطر الملفّات"]), report.lines],
    [pick(["Functions and methods", "الدوال والأساليب"]), report.functions],
    [pick(["Classes", "الأصناف"]), report.classes],
  ] as const;
  const coverage = [
    [isTS ? pick(["Functions with JSDoc", "الدوال الموثّقة بصيغة JSDoc"])
      : pick(["Functions with docstrings", "الدوال التي تتضمّن توثيقًا"]), report.documented],
    [pick(["Explicit return types", "الدوال التي تصرّح بنوع الإرجاع"]), report.annotated],
  ] as const;
  return <>
    <div className="rs-context" role="status">
      <strong>{imported ? pick(["Local report", "تقرير محلي مستورد"]) : pick(["Project source", "كود المشروع"])}</strong>
      {!imported && <code dir="ltr">{isTS ? "web/src/" : "sca/"}</code>}
      <span>{pick(["Skipped files", "الملفّات المتخطّاة"])} · {num(report.skipped)}</span>
      <span className="rs-tag">{language} AST</span>
    </div>
    <div className="rs-figures">
      {figures.map(([label, value]) => <div className="card" key={label}><span>{label}</span><strong>{num(value)}</strong></div>)}
    </div>
    <div className="rs-columns">
      <section className="card rs-panel">
        <h2>{pick(["Complexity per function", "توزيع تعقيد الدوال"])}</h2>
        {report.distribution.map((n, i) => (
          <div className="rs-bin" key={i}>
            <bdi dir="ltr">{["1 – 5", "6 – 10", "11 – 20", "21+"][i]}</bdi>
            <Bar value={ratio(n, report.functions)} />
            <strong>{num(n)}</strong><bdi dir="ltr">{percent(ratio(n, report.functions))}</bdi>
          </div>
        ))}
        <p className="dim small">{pick(["Each function starts at one. Branches, loops, exception handlers and short-circuit decisions increase the count.",
          "تبدأ كل دالة بنقطة، ويزداد العدد مع التفرّعات والحلقات ومعالجات الاستثناءات وقرارات التقييم المنطقي المختصر."])}</p>
      </section>
      <section className="card rs-panel">
        <h2>{pick(["Documentation and types", "التوثيق والأنواع"])}</h2>
        {coverage.map(([label, count]) => (
          <div key={label} className="rs-coverage">
            <div className="row"><span className="grow">{label}</span><strong>{num(count)}</strong>
              <bdi dir="ltr">{percent(ratio(count, report.functions))}</bdi></div>
            <Bar value={ratio(count, report.functions)} />
          </div>
        ))}
        <div className="rs-p90">
          <strong>{num(report.p90)}</strong>
          <span>{report.p90 === null ? pick(["No functions to measure", "لا توجد دوال للقياس"]) :
            pick(["At least 90% of functions have a complexity at or below this value.", "تعقيد ٩٠٪ من الدوال على الأقل لا يتجاوز هذه القيمة."])}</span>
        </div>
      </section>
    </div>
    <footer className="rs-source">
      <Icon name="info" size={18} /><div>{pick(["These are structural indicators. They do not measure correctness or security.",
        "تصف هذه المؤشرات بنية الكود. لا تقيس صحّة البرنامج أو أمانه."])}</div>
    </footer>
    <section className="card rs-panel rs-load rs-screen">
      <div className="grow">
        <h2>{pick(["Measure another project", "قياس مشروع آخر"])}</h2>
        <p>{pick(["Run this command from the repository root, then open the summary locally. No files are uploaded.",
          "نفّذ الأمر من مجلّد المشروع الرئيسي بعد استبدال المسار، ثم افتح الملخّص محليًا. لا يُرفع أي ملف."])}</p>
        <code dir="ltr">{isTS ? "node web/maintainability.mjs" : "python -m tools.maintainability"} "path/to/project" -o quality.json</code>
      </div>
      <input hidden type="file" accept=".json" ref={input} onChange={(event: Event) => {
        const field = event.target as HTMLInputElement;
        const file = field.files?.[0];
        field.value = "";
        if (file) void load(file);
      }} />
      <Button icon="folder" busy={loading} onClick={() => input.current?.click()}>{pick(["Open summary", "فتح الملخّص"])}</Button>
      {imported && <Button disabled={loading} onClick={() => { setError(false); onImport(null); }}>{pick(["Reset", "استعادة الأصل"])}</Button>}
      {error && <div role="alert">{pick(["Invalid summary or file over 16 KiB. The previous figures are unchanged.",
        "صيغة الملخّص غير صالحة أو حجمه يتجاوز ١٦ كيلوبايت. ما زالت الأرقام السابقة معروضة."])}</div>}
    </section>
  </>;
}

export function ResearchPage() {
  const [quality, setQuality] = useState(false);
  const [imported, setImported] = useState<Quality | null>(null);
  const [useTS, setUseTS] = useState(false);
  const [dataset, setDataset] = useState(datasets[0]);
  const [run, setRun] = useState(0);
  const rows = snapshot.experiments.filter((r) => r.dataset === dataset);
  const report = imported ?? (useTS ? typescript : snapshot.quality);

  return (
    <article className="page research">
      <header className="page-head">
        <div className="grow">
          <h1>{pick(["Project evaluation", "التقييم العلمي"])}</h1>
          <p>{quality ? pick(["Static measurements of source structure without execution.", "تحليل ساكن لبنية الكود دون تشغيله."])
            : pick(["Explore recorded experiments by dataset and version.", "استعرض التجارب المحفوظة حسب مجموعة البيانات والإصدار."])}</p>
        </div>
        <div className="row rs-screen">
          {quality ? <Button icon="download" onClick={() => saveText(JSON.stringify(report, null, 2), "quality.json")}>JSON</Button>
            : <Button icon="download" onClick={() => saveText(experimentsCsv(rows), dataset + "-evaluation.csv", "text/csv;charset=utf-8")}>
              {pick(["Dataset CSV", "بيانات المجموعة CSV"])}</Button>}
          <Button kind="primary" icon="print" onClick={() => window.print()}>{pick(["Print", "طباعة"])}</Button>
        </div>
      </header>
      <div className="tabs rs-screen">
        {[pick(["Experiment results", "نتائج التجارب"]), pick(["Maintainability", "قابلية الصيانة"])].map((label, i) => (
          <button key={i} className={"tab " + (quality === Boolean(i) ? "active" : "")}
            aria-pressed={quality === Boolean(i)} onClick={() => setQuality(Boolean(i))}>
            <Icon name={i ? "code" : "results"} />{label}
          </button>
        ))}
      </div>
      {quality ? <>
        {!imported && <div className="rs-controls rs-screen">
          <div role="group" aria-label={pick(["Source language", "لغة الكود"])} className="seg" dir="ltr">
            <button aria-pressed={!useTS} className={useTS ? "" : "on"} onClick={() => setUseTS(false)}>Python</button>
            <button aria-pressed={useTS} className={useTS ? "on" : ""} onClick={() => setUseTS(true)}>TypeScript</button>
          </div>
        </div>}
        <Maintenance report={report} imported={!!imported} onImport={setImported} />
      </> : <>
        <div className="rs-controls rs-screen">
          <div role="group" aria-label={pick(["Dataset", "مجموعة البيانات"])} className="seg" dir="ltr">
            {datasets.map((name) => (
              <button key={name} className={name === dataset ? "on" : ""} aria-pressed={name === dataset}
                onClick={() => { setDataset(name); setRun(0); }}>{name}</button>
            ))}
          </div>
          {rows.length > 1 && <label className="row">
            {pick(["Experiment", "التجربة"])}
            <select className="select" dir="auto" value={run} onChange={(e: Event) => setRun(Number((e.target as HTMLSelectElement).value))}>
              {rows.map((row, i) => <option key={i} value={i}>{runLabel(row)}</option>)}
            </select>
          </label>}
        </div>
        <Results r={rows[run]} rows={rows} />
      </>}
    </article>
  );
}
