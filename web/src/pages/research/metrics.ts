export interface Experiment {
  dataset: string;
  version: string | null;
  revision: string | null;
  source: string;
  cohort: string;
  tp: number;
  fp: number;
  fn: number;
  tn: number | null;
}

export function ratio(n: number, d: number) {
  return d === 0 ? null : n / d;
}

export function measures({ tp, fp, fn, tn }: Experiment) {
  return {
    precision: ratio(tp, tp + fp),
    recall: ratio(tp, tp + fn),
    f1: ratio(2 * tp, 2 * tp + fp + fn),
    fpr: tn === null ? null : ratio(fp, fp + tn),
  };
}

// All strings are from the fixed aggregate snapshot. Missing quantities stay blank.
export function experimentsCsv(rows: Experiment[]) {
  const header = "dataset,version,cohort,revision,source,tp,fp,fn,tn,precision,recall,f1,fpr";
  const lines = rows.map((r) => {
    const m = measures(r);
    return [r.dataset, r.version, r.cohort, r.revision, r.source, r.tp, r.fp, r.fn, r.tn,
      m.precision, m.recall, m.f1, m.fpr].join(",");
  });
  return [header, ...lines, ""].join("\r\n");
}

export interface Quality {
  schema: string;
  files: number;
  skipped: number;
  lines: number;
  classes: number;
  functions: number;
  documented: number;
  annotated: number;
  p90: number | null;
  distribution: number[];
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Accept aggregate JSON only. Never copy extra fields into an exported report. */
export function parseQuality(data: unknown): Quality | null {
  if (!data || typeof data !== "object") return null;
  const { schema, files, skipped, lines, classes, functions, documented, annotated,
    p90, distribution } = data as Quality;
  if (!["python-maintainability/1", "typescript-maintainability/1"].includes(schema) ||
    ![files, skipped, lines, classes, functions,
    documented, annotated].every(count) || files < 1 || documented > functions || annotated > functions ||
    !Array.isArray(distribution) || distribution.length !== 4 || !distribution.every(count) ||
    distribution.reduce((a, b) => a + b, 0) !== functions) return null;

  if (functions === 0) {
    if (p90 !== null) return null;
  } else {
    if (!count(p90) || p90 < 1) return null;
    const index = [5, 10, 20, Infinity].findIndex((limit) => p90 <= limit);
    const below = distribution.slice(0, index).reduce((a, b) => a + b, 0);
    const rank = Math.ceil(functions * 0.9);
    if (rank <= below || rank > below + distribution[index]) return null;
  }
  return { schema, files, skipped, lines, classes, functions, documented, annotated, p90, distribution };
}
