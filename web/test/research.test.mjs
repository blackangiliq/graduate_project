import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { measure } from "../maintainability.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { experimentsCsv, measures, parseQuality } from "../src/pages/research/metrics.ts";

const { experiments, quality } = JSON.parse(readFileSync(
  new URL("../src/pages/research/snapshot.json", import.meta.url), "utf8",
));

test("rates use raw counts, with different denominators", () => {
  assert.deepEqual(measures({ tp: 3, fp: 2, fn: 1, tn: 8 }),
    { precision: 3 / 5, recall: 3 / 4, f1: 6 / 9, fpr: 2 / 10 });
});

test("undefined rates stay distinct from measured zeros", () => {
  assert.deepEqual(measures({ tp: 0, fp: 0, fn: 4, tn: null }),
    { precision: null, recall: 0, f1: 0, fpr: null });
  assert.deepEqual(measures({ tp: 0, fp: 0, fn: 0, tn: 5 }),
    { precision: null, recall: null, f1: null, fpr: 0 });
});

test("CSV retains cohort, source and count provenance without filling missing values", () => {
  const lines = experimentsCsv(experiments).trimEnd().split("\r\n");
  assert.equal(lines.length, experiments.length + 1);
  for (const [i, r] of experiments.entries()) {
    const row = lines[i + 1].split(",");
    assert.equal(row.length, 13);
    assert.deepEqual(row.slice(0, 5), [r.dataset, r.version ?? "", r.cohort, r.revision ?? "", r.source]);
    if (r.tn === null) {
      assert.equal(row[8], "");
      assert.equal(row[12], "");
    }
  }
});

test("quality summaries round-trip and unknown properties are discarded", () => {
  assert.deepEqual(parseQuality({ ...quality, extra: "omit" }), quality);
  const empty = { ...quality, functions: 0, documented: 0, annotated: 0, p90: null, distribution: [0, 0, 0, 0] };
  assert.deepEqual(parseQuality(empty), empty);
});

test("malformed counts, distributions and ranks cannot replace a report", () => {
  for (const change of [
    { distribution: [1, 2, 3, 4] }, { distribution: {} }, { schema: "old" },
    { files: 0 }, { documented: quality.functions + 1 }, { skipped: -1 }, { functions: 0.5 },
    { annotated: "10" }, { lines: Number.MAX_VALUE }, { p90: 0 }, { p90: 1 },
  ]) assert.equal(parseQuality({ ...quality, ...change }), null);
  assert.equal(parseQuality(null), null);
});

test("TypeScript and TSX syntax trees exclude declarations and separate nested functions", (t) => {
  const root = mkdtempSync(join(tmpdir(), "quality-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, "ignore.d.ts"), "declare function other(): void;");
  writeFileSync(join(root, "broken.ts"), "if }");
  writeFileSync(join(root, "sample.tsx"), [
    'throw new Error("No execution");',
    "/** Component */",
    "function View({ n }: Props): JSX.Element {",
    "  const child = () => n && n > 2 ? n : 0;",
    "  return <div>{n ? child() : 1}</div>;",
    "}",
    "class Queue { add(n: number) { return n; } }",
  ].join("\r\n"));
  const result = measure(root);
  assert.deepEqual(result, {
    schema: "typescript-maintainability/1", files: 1, skipped: 1, lines: 7, classes: 1,
    functions: 3, documented: 1, annotated: 1, p90: 3, distribution: [3, 0, 0, 0],
  });
  assert.deepEqual(parseQuality(result), result);
});

test("the stored TypeScript summary is a valid local report", () => {
  const summary = JSON.parse(readFileSync(new URL("../src/pages/research/typescript.json", import.meta.url), "utf8"));
  assert.deepEqual(parseQuality(summary), summary);
});
