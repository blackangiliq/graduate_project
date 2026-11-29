// English is written in the code; Arabic comes from this dictionary (keyed by the English
// text). {0}, {1} ... are replaced by the arguments.
import { AR } from "./i18n_ar";
import type { Pair } from "./types";

export type Lang = "en" | "ar";

let current: Lang = "en";

export function setLang(lang: Lang): void {
  current = lang;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
}

export function getLang(): Lang {
  return current;
}

export function t(text: string, ...args: (string | number)[]): string {
  let out = current === "ar" ? AR[text] ?? text : text;
  args.forEach((arg, index) => {
    out = out.split(`{${index}}`).join(String(arg));
  });
  return out;
}

/** The text of a [English, Arabic] pair, or a plain string, in the current language. */
export function pick(value: Pair | string | undefined | null): string {
  if (!value) return "";
  if (typeof value === "string") return value;
  return current === "ar" ? value[1] || value[0] : value[0];
}

export function num(value: number | undefined | null, digits = 0): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "–";
  return value.toLocaleString(current === "ar" ? "ar-EG" : "en-US", {
    maximumFractionDigits: digits,
    minimumFractionDigits: digits,
  });
}

export function when(iso: string | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(current === "ar" ? "ar-EG" : "en-GB", {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

export const SEVERITY_LABEL: Record<string, Pair> = {
  critical: ["Critical", "حرجة"],
  high: ["High", "عالية"],
  medium: ["Medium", "متوسطة"],
  low: ["Low", "منخفضة"],
  info: ["Info", "معلومة"],
};

export const STATUS_LABEL: Record<string, Pair> = {
  open: ["Open", "مفتوحة"],
  needs_review: ["Needs review", "تحتاج مراجعة"],
  likely_false_positive: ["Likely false alarm", "إنذار كاذب محتمل"],
  dismissed: ["Dismissed", "مستبعدة"],
};

export const TIER_LABEL: Record<string, Pair> = {
  confirmed: ["Confirmed", "مؤكَّدة"],
  probable: ["Probable", "محتملة"],
};

export const LANGUAGE_NAMES: Record<string, string> = {
  python: "Python", javascript: "JavaScript", typescript: "TypeScript", php: "PHP",
  java: "Java", kotlin: "Kotlin", dart: "Dart", html: "HTML", config: "Config", any: "Any",
  data: "Scripts/data",
};
