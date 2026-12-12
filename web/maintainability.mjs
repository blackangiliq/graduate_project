/** Structural metrics only. Parse TS/TSX in memory without loading the target project. */
import { lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const skippedFolders = new Set([".git", "node_modules", "build", "dist", "coverage", ".next", ".venv"]);
const sourceName = (name) => /\.(ts|tsx)$/i.test(name) && !/\.d\.ts$/i.test(name);

function* files(path) {
  const stat = lstatSync(path);
  if (stat.isFile() && sourceName(path)) yield path;
  if (!stat.isDirectory()) return;
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    if (entry.isDirectory() && !skippedFolders.has(entry.name)) yield* files(join(path, entry.name));
    if (entry.isFile() && sourceName(entry.name)) yield join(path, entry.name);
  }
}

const logical = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

function complexity(body) {
  let score = 1;
  function visit(node) {
    if (ts.isFunctionLike(node) || ts.isClassLike(node)) return;
    if (ts.isIfStatement(node) || ts.isConditionalExpression(node) || ts.isForStatement(node) ||
        ts.isForOfStatement(node) || ts.isForInStatement(node) || ts.isWhileStatement(node) ||
        ts.isDoStatement(node) || ts.isCatchClause(node) || ts.isCaseClause(node) ||
        (ts.isBinaryExpression(node) && logical.has(node.operatorToken.kind))) score++;
    ts.forEachChild(node, visit);
  }
  visit(body);
  return score;
}

export function measure(path) {
  const report = {
    schema: "typescript-maintainability/1",
    files: 0, skipped: 0, lines: 0, classes: 0, functions: 0, documented: 0, annotated: 0,
    p90: null, distribution: [0, 0, 0, 0],
  };
  const scores = [];
  function visit(node) {
    if (ts.isClassLike(node)) report.classes++;
    if (ts.isFunctionLike(node) && node.body) {
      const score = complexity(node.body);
      scores.push(score);
      report.distribution[score <= 5 ? 0 : score <= 10 ? 1 : score <= 20 ? 2 : 3]++;
      if (ts.getJSDocCommentsAndTags(node).length) report.documented++;
      if (node.type) report.annotated++;
    }
    ts.forEachChild(node, visit);
  }

  for (const file of files(path)) {
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(file));
    } catch {
      report.skipped++;
      continue;
    }
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    if (source.parseDiagnostics.length) {
      report.skipped++;
      continue;
    }
    visit(source);
    report.files++;
    report.lines += source.getLineStarts().length - Number(!text || /[\r\n\u2028\u2029]$/.test(text));
  }
  if (!report.files) throw new Error("No TypeScript files could be parsed.");
  scores.sort((a, b) => a - b);
  report.functions = scores.length;
  report.p90 = scores[Math.ceil(0.9 * scores.length) - 1] ?? null;
  return report;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [path, flag, output, ...extra] = process.argv.slice(2);
    if (path === "--snapshot" || path === "--check") {
      const report = measure(fileURLToPath(new URL("./src", import.meta.url)));
      if (report.skipped) throw new Error("Some TypeScript files could not be parsed.");
      const file = new URL("./src/pages/research/typescript.json", import.meta.url);
      if (path === "--check") {
        if (JSON.stringify(report) !== JSON.stringify(JSON.parse(readFileSync(file, "utf8")))) {
          throw new Error("Stale summary. Run node web/maintainability.mjs --snapshot");
        }
      } else {
        writeFileSync(file, JSON.stringify(report, null, 2) + "\n");
      }
    } else {
      if (!path || (flag && (flag !== "-o" || !output)) || extra.length) {
        throw new Error("Usage: node web/maintainability.mjs path [-o quality.json]");
      }
      const json = JSON.stringify(measure(path), null, 2);
      if (output) writeFileSync(output, json + "\n", { flag: "wx" });
      else console.log(json);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
