// A single portable document. No app shell, API, server or external assets.
import { writeFile } from "node:fs/promises";
import { build } from "vite";

const result = await build({
  configFile: false,
  publicDir: false,
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  build: {
    write: false,
    lib: { entry: "src/research-standalone.tsx", formats: ["iife"], name: "Presentation" },
  },
});
const output = (Array.isArray(result) ? result[0] : result).output;
const script = output.find((file) => file.type === "chunk");
const css = output.find((file) => file.fileName.endsWith(".css"));
if (output.length !== 2 || !script || !css) throw new Error("Expected one script and one stylesheet.");
const html = [
  '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width, initial-scale=1">',
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'">',
  "<title>التقييم العلمي · Secure Code Analyzer</title>",
  "<style>" + css.source + "</style></head><body><div id=\"root\"></div>",
  "<script>" + script.code.replace(/<\/script/gi, "<\\/script") + "</script></body></html>",
];
await writeFile(new URL("../docs/Research.html", import.meta.url), html.join("\n"), "utf8");
