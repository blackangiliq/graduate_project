// Regular-expression helpers for the rule editor: a tokenizer for Python `re` syntax that
// colours and explains each part of a pattern, the cheat sheet, the insertable snippets
// and a builder that turns an example line into a pattern.
import type { Pair } from "../../types";

export interface Token {
  text: string;
  kind: "literal" | "escape" | "class" | "group" | "close" | "quant" | "alt" | "anchor" | "dot" | "error";
  explain: Pair;
  depth: number;
}

const ESCAPES: Record<string, Pair> = {
  d: ["a digit 0-9", "رقم من 0 إلى 9"],
  D: ["any character that is not a digit", "أي حرف ليس رقماً"],
  w: ["a word character: letter, digit or _", "حرف كلمة: حرف أو رقم أو _"],
  W: ["any character that is not a word character", "أي حرف ليس من حروف الكلمات"],
  s: ["a whitespace character (space, tab, newline)", "مسافة بيضاء (مسافة أو Tab أو سطر جديد)"],
  S: ["any character that is not whitespace", "أي حرف ليس مسافة"],
  b: ["a word boundary: the start or end of a word", "حد كلمة: بداية الكلمة أو نهايتها"],
  B: ["not a word boundary", "ليس حد كلمة"],
  A: ["the very start of the text", "بداية النص تماماً"],
  Z: ["the very end of the text", "نهاية النص تماماً"],
  n: ["a newline", "سطر جديد"],
  t: ["a tab", "علامة Tab"],
  r: ["a carriage return", "رجوع العربة (CR)"],
};

function escapeExplain(ch: string): Pair {
  if (ESCAPES[ch]) return ESCAPES[ch];
  if (/[1-9]/.test(ch)) return [`the same text that group ${ch} matched`, `النص نفسه الذي طابقته المجموعة ${ch}`];
  return [`the character "${ch}" itself (escaped, so it is not special)`, `الحرف "${ch}" نفسه (مُهرَّب فلا يُعامل كرمز خاص)`];
}

function classExplain(body: string): Pair {
  const negated = body.startsWith("^");
  const inner = negated ? body.slice(1) : body;
  const parts: string[] = [];
  const partsAr: string[] = [];
  const re = /\\(.)|(.)-(.)|(.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(inner))) {
    if (m[1]) { const e = escapeExplain(m[1]); parts.push(e[0]); partsAr.push(e[1]); }
    else if (m[2]) { parts.push(`${m[2]} to ${m[3]}`); partsAr.push(`من ${m[2]} إلى ${m[3]}`); }
    else if (m[4]) { parts.push(`"${m[4]}"`); partsAr.push(`"${m[4]}"`); }
  }
  const en = parts.slice(0, 6).join(", ") + (parts.length > 6 ? ", …" : "");
  const ar = partsAr.slice(0, 6).join("، ") + (partsAr.length > 6 ? "، …" : "");
  return negated
    ? [`one character that is NOT: ${en}`, `حرف واحد ليس من: ${ar}`]
    : [`one character from: ${en}`, `حرف واحد من: ${ar}`];
}

function quantExplain(q: string): Pair {
  const lazy = q.length > 1 && q.endsWith("?") && !/^\{/.test(q) ? true : /\}\?$/.test(q);
  const base = lazy ? q.slice(0, -1) : q;
  let out: Pair;
  if (base === "*") out = ["repeat the part before 0 or more times", "كرّر الجزء السابق 0 مرة أو أكثر"];
  else if (base === "+") out = ["repeat the part before 1 or more times", "كرّر الجزء السابق مرة أو أكثر"];
  else if (base === "?") out = ["the part before is optional (0 or 1 time)", "الجزء السابق اختياري (0 أو 1 مرة)"];
  else {
    const m = /^\{(\d*)(,?)(\d*)\}$/.exec(base);
    if (!m) out = ["a repeat count", "عدد تكرار"];
    else if (!m[2]) out = [`exactly ${m[1]} times`, `${m[1]} مرات بالضبط`];
    else if (!m[3]) out = [`at least ${m[1] || 0} times`, `على الأقل ${m[1] || 0} مرات`];
    else out = [`between ${m[1] || 0} and ${m[3]} times`, `بين ${m[1] || 0} و ${m[3]} مرات`];
  }
  if (lazy) out = [out[0] + ", as few as possible (lazy)", out[1] + "، بأقل عدد ممكن (كسول)"];
  return out;
}

const GROUPS: [RegExp, (m: RegExpExecArray) => Pair][] = [
  [/^\(\?P<(\w+)>/, (m) => [`start of the named group "${m[1]}"`, `بداية المجموعة المسمّاة "${m[1]}"`]],
  [/^\(\?P=(\w+)\)/, (m) => [`the same text the group "${m[1]}" matched`, `النص نفسه الذي طابقته المجموعة "${m[1]}"`]],
  [/^\(\?:/, () => ["start of a group that is not captured (only groups the parts)", "بداية مجموعة لا تُحفظ (تجمع الأجزاء فقط)"]],
  [/^\(\?=/, () => ["followed by … (look ahead, not part of the match)", "يليه … (نظرة للأمام، لا تدخل في المطابقة)"]],
  [/^\(\?!/, () => ["NOT followed by … (negative look ahead)", "لا يليه … (نظرة سلبية للأمام)"]],
  [/^\(\?<=/, () => ["preceded by … (look behind)", "يسبقه … (نظرة للخلف)"]],
  [/^\(\?<!/, () => ["NOT preceded by … (negative look behind)", "لا يسبقه … (نظرة سلبية للخلف)"]],
  [/^\(\?#[^)]*\)/, () => ["a comment, ignored", "تعليق، يُتجاهل"]],
  [/^\(\?[aiLmsux]+\)/, (m) => [`flags for the whole pattern: ${m[0].slice(2, -1)} (i = ignore case, s = . matches newlines, m = ^ $ per line, x = verbose)`, `خيارات للنمط كله: ${m[0].slice(2, -1)} (i تجاهل حالة الأحرف، s النقطة تطابق السطر الجديد، m ‏^ و $ لكل سطر، x نمط مطوّل)`]],
  [/^\(/, () => ["start of a group (captured)", "بداية مجموعة (تُحفظ)"]],
];

/** Split a Python regular expression into explained tokens. */
export function tokenize(pattern: string): Token[] {
  const tokens: Token[] = [];
  let depth = 0;
  let i = 0;
  const opens: number[] = [];
  while (i < pattern.length) {
    const rest = pattern.slice(i);
    const ch = pattern[i];
    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next === undefined) { tokens.push({ text: "\\", kind: "error", explain: ["a backslash at the end escapes nothing", "شرطة مائلة عكسية في النهاية لا تُهرّب شيئاً"], depth }); i++; continue; }
      const kind = /[bBAZ]/.test(next) ? "anchor" : /[dDwWsSntr1-9]/.test(next) ? "escape" : "literal";
      tokens.push({ text: "\\" + next, kind: kind === "literal" ? "escape" : kind, explain: escapeExplain(next), depth });
      i += 2;
      continue;
    }
    if (ch === "[") {
      let j = i + 1;
      if (pattern[j] === "^") j++;
      if (pattern[j] === "]") j++;
      while (j < pattern.length && pattern[j] !== "]") j += pattern[j] === "\\" ? 2 : 1;
      if (j >= pattern.length) { tokens.push({ text: rest, kind: "error", explain: ["a [ without its closing ]", "قوس [ بلا قوس إغلاق ]"], depth }); break; }
      const text = pattern.slice(i, j + 1);
      tokens.push({ text, kind: "class", explain: classExplain(text.slice(1, -1)), depth });
      i = j + 1;
      continue;
    }
    if (ch === "(") {
      for (const [re, explain] of GROUPS) {
        const m = re.exec(rest);
        if (m) {
          const closesItself = m[0].endsWith(")");
          tokens.push({ text: m[0], kind: "group", explain: explain(m), depth });
          if (!closesItself) { opens.push(tokens.length - 1); depth++; }
          i += m[0].length;
          break;
        }
      }
      continue;
    }
    if (ch === ")") {
      if (!opens.length) tokens.push({ text: ")", kind: "error", explain: ["a ) without an opening (", "قوس ) بلا قوس فتح ("], depth });
      else { opens.pop(); depth--; tokens.push({ text: ")", kind: "close", explain: ["end of the group", "نهاية المجموعة"], depth }); }
      i++;
      continue;
    }
    const quant = /^(\*\??|\+\??|\?\??|\{\d*,?\d*\}\??)/.exec(rest);
    if (quant && (quant[0][0] !== "{" || /^\{\d/.test(quant[0]) || /^\{,\d/.test(quant[0]))) {
      const previous = tokens[tokens.length - 1];
      if (!previous || previous.kind === "alt" || previous.kind === "group" || previous.kind === "quant") {
        tokens.push({ text: quant[0], kind: "error", explain: ["nothing to repeat here", "لا يوجد ما يُكرَّر هنا"], depth });
      } else tokens.push({ text: quant[0], kind: "quant", explain: quantExplain(quant[0]), depth });
      i += quant[0].length;
      continue;
    }
    if (ch === "|") { tokens.push({ text: "|", kind: "alt", explain: ["OR: the part before or the part after", "أو: الجزء السابق أو الجزء اللاحق"], depth }); i++; continue; }
    if (ch === "^") { tokens.push({ text: "^", kind: "anchor", explain: ["the start of the line", "بداية السطر"], depth }); i++; continue; }
    if (ch === "$") { tokens.push({ text: "$", kind: "anchor", explain: ["the end of the line", "نهاية السطر"], depth }); i++; continue; }
    if (ch === ".") { tokens.push({ text: ".", kind: "dot", explain: ["any one character (escape it as \\. for a real dot)", "أي حرف واحد (اكتب \\. للنقطة الحقيقية)"], depth }); i++; continue; }
    // a run of plain characters
    let j = i;
    while (j < pattern.length && !"\\[]()|^$.*+?{".includes(pattern[j])) j++;
    if (j === i) j = i + 1;
    let text = pattern.slice(i, j);
    // a quantifier applies to the last character only: keep it separate
    if (text.length > 1 && /^[*+?{]/.test(pattern[j] || "")) { j -= 1; text = pattern.slice(i, j); }
    tokens.push({ text, kind: "literal", explain: [`the text "${text}"`, `النص "${text}"`], depth });
    i = j;
  }
  for (const index of opens) {
    tokens[index] = { ...tokens[index], kind: "error", explain: ["this ( is never closed", "قوس ( هذا لم يُغلق"] };
  }
  return tokens;
}

const COMMON: Record<string, Pair> = {
  "\\s*": ["optional spaces (any number, also none)", "مسافات اختيارية (أي عدد، أو لا شيء)"],
  "\\s+": ["one or more spaces", "مسافة واحدة أو أكثر"],
  "\\w+": ["a name or word (letters, digits, _)", "اسم أو كلمة (حروف وأرقام و _)"],
  "\\d+": ["a number", "رقم"],
  ".*": ["anything (as much as possible)", "أي شيء (بأكبر قدر ممكن)"],
  ".*?": ["anything (as little as possible)", "أي شيء (بأقل قدر ممكن)"],
  "[^)]*": ["anything up to the next )", "أي شيء حتى القوس ) التالي"],
};

/** Tokens for the explanation: a part and the repeat that follows it read as one line. */
export function mergeQuantifiers(tokens: Token[]): Token[] {
  const out: Token[] = [];
  for (const token of tokens) {
    const previous = out[out.length - 1];
    if (token.kind === "quant" && previous && previous.kind !== "close" && previous.kind !== "error") {
      const text = previous.text + token.text;
      out[out.length - 1] = {
        ...previous, text,
        explain: COMMON[text] || [`${previous.explain[0]}; ${token.explain[0]}`, `${previous.explain[1]}؛ ${token.explain[1]}`],
      };
    } else out.push(token);
  }
  return out;
}

/** Warnings about patterns that are slow, too broad or easy to get wrong. */
export function lint(pattern: string): Pair[] {
  const out: Pair[] = [];
  if (!pattern.trim()) return out;
  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/.test(pattern)) out.push(["A repeated group that itself repeats (like (a+)+) can be very slow on some lines. The checker refuses it.", "مجموعة مكرّرة بداخلها تكرار (مثل (a+)+) قد تكون بطيئة جداً على بعض الأسطر، ويرفضها المدقّق."]);
  if (/^\.\*|\.\*$/.test(pattern)) out.push(["A leading or trailing .* adds nothing: a rule already looks anywhere in the line.", "‏.* في بداية النمط أو نهايته لا تضيف شيئاً: القاعدة تبحث في أي مكان من السطر أصلاً."]);
  if (/(^|[^\\])\.(?![*+?])[a-z]/i.test(pattern) && /\w\.\w/.test(pattern)) out.push(["A dot between words matches any character. Write \\. to match a real dot (for example in os\\.system).", "النقطة بين الكلمات تطابق أي حرف. اكتب \\. لتطابق نقطة حقيقية (مثل os\\.system)."]);
  if (/^[\w$]+\s*\\?\(?$/.test(pattern) && !/\\b/.test(pattern)) out.push(["Start a function name with \\b, so that exec does not also match myexec.", "ابدأ اسم الدالة بـ \\b حتى لا تطابق exec كلمةَ myexec أيضاً."]);
  if (pattern.length > 400) out.push(["The pattern is long. Split it into two rules or use an exclude pattern.", "النمط طويل. قسّمه إلى قاعدتين أو استخدم نمط استثناء."]);
  if (/\(\?[imsx]+\)/.test(pattern.slice(1))) out.push(["Inline flags like (?i) must be at the very start. Prefer the 'Ignore case' switch.", "الخيارات مثل (?i) يجب أن تكون في البداية تماماً. الأفضل استخدام مفتاح «تجاهل حالة الأحرف»."]);
  return out;
}

/** The pattern as a JavaScript RegExp, for highlighting only (the server decides). */
export function toJs(pattern: string, ignoreCase: boolean): RegExp | null {
  let source = pattern;
  let flags = ignoreCase ? "gi" : "g";
  const inline = /^\(\?([aiLmsux]+)\)/.exec(source);
  if (inline) {
    if (inline[1].includes("i")) flags = "gi";
    if (inline[1].includes("s")) flags += "s";
    source = source.slice(inline[0].length);
  }
  source = source.replace(/\(\?P<(\w+)>/g, "(?<$1>").replace(/\(\?P=(\w+)\)/g, "\\k<$1>").replace(/\\Z/g, "$").replace(/\\A/g, "^");
  try {
    return new RegExp(source, flags);
  } catch {
    return null;
  }
}

export function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export interface Piece {
  text: string;
  kind: "word" | "space" | "punct" | "string" | "number";
  variable: boolean;
}

/** Split an example line into pieces the user can mark as "variable". */
export function pieces(line: string): Piece[] {
  const out: Piece[] = [];
  const re = /("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|(\s+)|(\d+(?:\.\d+)?)|([A-Za-z_$][\w$]*)|(::|->|=>|===?|!==?|&&|\|\||\?\.|\?\?|<=|>=|\+=|-=|\.\.\.?|[^\sA-Za-z_$\d"'`])/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m[1]) out.push({ text: m[1], kind: "string", variable: false });
    else if (m[2]) out.push({ text: m[2], kind: "space", variable: false });
    else if (m[3]) out.push({ text: m[3], kind: "number", variable: false });
    else if (m[4]) out.push({ text: m[4], kind: "word", variable: false });
    else out.push({ text: m[5], kind: "punct", variable: false });
  }
  return out;
}

const TIGHT = new Set([".", "::", "->", "?."]);

/** The pattern for an example line: literal text, flexible spaces, variable parts. */
export function buildPattern(list: Piece[]): string {
  let out = "";
  let first = true;
  for (let index = 0; index < list.length; index++) {
    const piece = list[index];
    if (piece.kind === "space") {
      if (!out.endsWith("\\s*")) out += "\\s*";
      continue;
    }
    let part: string;
    if (piece.variable) {
      part = piece.kind === "string" ? `["'\`][^"'\`]*["'\`]` : piece.kind === "number" ? "\\d+" : piece.kind === "word" ? "[\\w$.]+" : `[^\\s]`;
    } else {
      part = escapeRegex(piece.text);
      if (first && piece.kind === "word") part = "\\b" + part;
    }
    // punctuation next to words may be surrounded by optional spaces in other code, but
    // member access is written without them: obj.name, Class::name, $obj->name, a?.b
    const prev = list[index - 1];
    if (!first && piece.kind === "punct" && prev && prev.kind !== "space" && !TIGHT.has(piece.text) && !out.endsWith("\\s*")) out += "\\s*";
    else if (!first && prev && prev.kind === "punct" && !out.endsWith("\\s*") && !TIGHT.has(prev.text)) out += "\\s*";
    out += part;
    first = false;
  }
  return out.replace(/(\\s\*)+$/, "");
}

export interface Cheat {
  syntax: string;
  meaning: Pair;
  example?: string;
  matches?: string;
}

export const CHEAT_SHEET: { title: Pair; items: Cheat[] }[] = [
  {
    title: ["Plain characters", "الحروف العادية"],
    items: [
      { syntax: "abc", meaning: ["The text abc exactly. Most characters match themselves.", "النص abc حرفياً. معظم الحروف تطابق نفسها."], example: "eval", matches: "eval(x)" },
      { syntax: "\\.", meaning: ["A real dot. These must be escaped with \\ to lose their special meaning: . * + ? ( ) [ ] { } | ^ $ \\", "نقطة حقيقية. هذه الرموز تُهرَّب بـ \\ لتفقد معناها الخاص: . * + ? ( ) [ ] { } | ^ $ \\"], example: "os\\.system", matches: "os.system(cmd)" },
      { syntax: "\\(", meaning: ["A real opening bracket, as in a function call.", "قوس فتح حقيقي، كما في استدعاء دالة."], example: "exec\\(", matches: "exec(code)" },
      { syntax: "\\\\", meaning: ["A real backslash.", "شرطة مائلة عكسية حقيقية."], example: "C:\\\\temp", matches: "C:\\temp" },
      { syntax: "\\t \\n", meaning: ["A tab, a newline.", "علامة Tab، سطر جديد."] },
      { syntax: "\\x41", meaning: ["The character with hex code 41 (A).", "الحرف ذو الرمز الست عشري 41 (A)."] },
    ],
  },
  {
    title: ["Character classes", "فئات الحروف"],
    items: [
      { syntax: ".", meaning: ["Any one character except a newline.", "أي حرف واحد عدا السطر الجديد."], example: "a.c", matches: "abc, a-c" },
      { syntax: "\\d", meaning: ["A digit 0-9. \\D is any non-digit.", "رقم 0-9. ‏\\D أي حرف ليس رقماً."], example: "port\\s*=\\s*\\d+", matches: "port = 8080" },
      { syntax: "\\w", meaning: ["A letter, digit or underscore. \\W is the opposite.", "حرف أو رقم أو شرطة سفلية. ‏\\W عكسها."], example: "\\$\\w+", matches: "$user_id" },
      { syntax: "\\s", meaning: ["A space, tab or newline. \\S is any non-space.", "مسافة أو Tab أو سطر جديد. ‏\\S أي حرف ليس مسافة."], example: "if\\s*\\(", matches: "if (x), if(x)" },
      { syntax: "[abc]", meaning: ["One of the characters a, b or c.", "حرف واحد من a أو b أو c."], example: "[\"']", matches: "\" or '" },
      { syntax: "[^abc]", meaning: ["One character that is not a, b or c.", "حرف واحد ليس a ولا b ولا c."], example: "\\([^)]*\\)", matches: "(any arguments)" },
      { syntax: "[a-z0-9]", meaning: ["A range: one lowercase letter or digit.", "مدى: حرف صغير واحد أو رقم."], example: "[A-Fa-f0-9]{32}", matches: "an MD5 hex string" },
      { syntax: "[\\w.-]", meaning: ["Classes can hold escapes too: a word character, a dot or a dash.", "يمكن أن تحتوي الفئة على رموز مهرّبة أيضاً: حرف كلمة أو نقطة أو شرطة."] },
    ],
  },
  {
    title: ["Positions (anchors)", "المواضع (المراسي)"],
    items: [
      { syntax: "\\b", meaning: ["A word boundary. \\bexec matches exec( but not myexec(.", "حد كلمة. ‏\\bexec تطابق exec( ولا تطابق myexec(."], example: "\\bmd5\\b", matches: "md5(x) but not md5sum" },
      { syntax: "\\B", meaning: ["Not a word boundary.", "ليس حد كلمة."] },
      { syntax: "^", meaning: ["The start of the line.", "بداية السطر."], example: "^\\s*import\\s", matches: "import os" },
      { syntax: "$", meaning: ["The end of the line.", "نهاية السطر."], example: ";\\s*$", matches: "a line that ends with ;" },
    ],
  },
  {
    title: ["Repeats (quantifiers)", "التكرار (المكمِّمات)"],
    items: [
      { syntax: "*", meaning: ["The part before, 0 or more times.", "الجزء السابق 0 مرة أو أكثر."], example: "\\s*", matches: "no space or many" },
      { syntax: "+", meaning: ["The part before, 1 or more times.", "الجزء السابق مرة أو أكثر."], example: "\\w+", matches: "a name" },
      { syntax: "?", meaning: ["The part before is optional.", "الجزء السابق اختياري."], example: "https?://", matches: "http:// and https://" },
      { syntax: "{3}", meaning: ["Exactly 3 times.", "3 مرات بالضبط."], example: "\\d{3}", matches: "123" },
      { syntax: "{2,5}", meaning: ["Between 2 and 5 times. {2,} is 2 or more.", "بين 2 و 5 مرات. ‏{2,} تعني 2 أو أكثر."], example: "[A-Za-z0-9]{20,}", matches: "a long token" },
      { syntax: "*?  +?", meaning: ["Lazy: as few as possible, so .*? stops at the first match of what follows.", "كسول: بأقل عدد ممكن، فتتوقف .*? عند أول تطابق لما بعدها."], example: "\"(.*?)\"", matches: "the first quoted string" },
    ],
  },
  {
    title: ["Groups and choices", "المجموعات والاختيارات"],
    items: [
      { syntax: "a|b", meaning: ["a or b. Put choices in a group to limit them.", "a أو b. ضع الاختيارات داخل مجموعة لتحديدها."], example: "\\b(md5|sha1)\\(", matches: "md5( or sha1(" },
      { syntax: "(...)", meaning: ["A group: repeat or choose a whole part. It is also captured.", "مجموعة: لتكرار جزء كامل أو الاختيار بينه. وتُحفظ أيضاً."], example: "(\\.\\./)+", matches: "../../" },
      { syntax: "(?:...)", meaning: ["A group that is not captured. Use it when you only need grouping.", "مجموعة لا تُحفظ. استخدمها عندما تحتاج التجميع فقط."], example: "(?:GET|POST)", matches: "GET or POST" },
      { syntax: "(?P<name>...)", meaning: ["A named group (Python syntax).", "مجموعة مسمّاة (صيغة بايثون)."] },
      { syntax: "\\1  (?P=name)", meaning: ["The same text as group 1 / the named group matched.", "النص نفسه الذي طابقته المجموعة 1 أو المجموعة المسمّاة."], example: "([\"']).*?\\1", matches: "\"text\" or 'text'" },
    ],
  },
  {
    title: ["Look around (conditions)", "النظر حول الموضع (الشروط)"],
    items: [
      { syntax: "(?=...)", meaning: ["Followed by ..., without including it in the match.", "يليه ... دون أن يدخل في المطابقة."], example: "password(?=\\s*=)", matches: "password before =" },
      { syntax: "(?!...)", meaning: ["NOT followed by .... Good for skipping safe variants.", "لا يليه .... مفيد لتجاوز الحالات الآمنة."], example: "http://(?!localhost|127\\.0\\.0\\.1)", matches: "http:// except local addresses" },
      { syntax: "(?<=...)", meaning: ["Preceded by ... (fixed length only in Python).", "يسبقه ... (بطول ثابت فقط في بايثون)."], example: "(?<=\\$_GET\\[)\\w+", matches: "the key in $_GET[key]" },
      { syntax: "(?<!...)", meaning: ["NOT preceded by ....", "لا يسبقه ...."], example: "(?<!\\.)\\beval\\(", matches: "eval( but not obj.eval(" },
    ],
  },
  {
    title: ["Flags", "الخيارات"],
    items: [
      { syntax: "(?i)", meaning: ["Ignore upper/lower case. Prefer the 'Ignore case' switch of the rule.", "تجاهل حالة الأحرف. الأفضل استخدام مفتاح «تجاهل حالة الأحرف» في القاعدة."], example: "(?i)select", matches: "SELECT, select" },
      { syntax: "(?s) (?m) (?x)", meaning: ["s: . also matches newlines; m: ^ and $ at every line; x: spaces in the pattern are ignored. Rules read one line at a time, so these are rarely needed.", "s: النقطة تطابق السطر الجديد؛ m: ‏^ و $ لكل سطر؛ x: تُتجاهل المسافات في النمط. القواعد تقرأ سطراً واحداً في كل مرة فنادراً ما تحتاجها."] },
    ],
  },
];

export interface Recipe {
  title: Pair;
  pattern: string;
  languages: string[];
  cwe?: string;
  vulnerable?: string;
  safe?: string;
}

export const RECIPES: Recipe[] = [
  { title: ["A call of a dangerous function", "استدعاء دالة خطرة"], pattern: "\\bexec\\s*\\(", languages: ["any"], vulnerable: "exec(cmd)", safe: "execute_query(q)" },
  { title: ["SQL built by joining strings", "استعلام SQL مبني بدمج النصوص"], pattern: "(?i)\\b(select|insert|update|delete)\\b[^;]*[\"'`]\\s*(\\+|\\.)\\s*\\$?\\w", languages: ["any"], cwe: "CWE-89", vulnerable: "\"SELECT * FROM u WHERE id=\" + id", safe: "\"SELECT * FROM u WHERE id = ?\"" },
  { title: ["PHP request input", "مدخلات الطلب في PHP"], pattern: "\\$_(GET|POST|REQUEST|COOKIE|SERVER)\\s*\\[", languages: ["php"], vulnerable: "$id = $_GET['id'];" },
  { title: ["Laravel raw SQL", "SQL خام في Laravel"], pattern: "\\b(DB::raw|whereRaw|selectRaw|orderByRaw|havingRaw)\\s*\\(\\s*[\"'][^\"']*[\"']\\s*\\.", languages: ["php"], cwe: "CWE-89", vulnerable: "->whereRaw('name = ' . $name)", safe: "->whereRaw('name = ?', [$name])" },
  { title: ["Express request data in the response", "بيانات طلب Express في الاستجابة"], pattern: "\\bres\\.(send|write|end)\\s*\\([^)]*\\breq\\.(query|body|params)\\b", languages: ["javascript"], cwe: "CWE-79", vulnerable: "res.send('Hi ' + req.query.name)", safe: "res.send(escape(name))" },
  { title: ["React/Next.js raw HTML", "HTML خام في React/Next.js"], pattern: "\\bdangerouslySetInnerHTML\\s*=\\s*\\{", languages: ["javascript"], cwe: "CWE-79", vulnerable: "<div dangerouslySetInnerHTML={{ __html: bio }} />" },
  { title: ["Android intent data", "بيانات Intent في Android"], pattern: "\\bget(String|Int|Boolean|Parcelable|Serializable)?Extras?\\s*\\(", languages: ["java", "kotlin"], vulnerable: "val url = intent.getStringExtra(\"url\")" },
  { title: ["WebView JavaScript turned on", "تفعيل JavaScript في WebView"], pattern: "\\bsetJavaScriptEnabled\\s*\\(\\s*true\\s*\\)|\\.javaScriptEnabled\\s*=\\s*true", languages: ["java", "kotlin"], cwe: "CWE-79", vulnerable: "settings.javaScriptEnabled = true", safe: "settings.javaScriptEnabled = false" },
  { title: ["Cleartext http:// address", "عنوان http:// غير مشفّر"], pattern: "[\"']http://(?!localhost|127\\.0\\.0\\.1|10\\.0\\.2\\.2|schemas\\.android\\.com)[^\"'\\s]+", languages: ["any"], cwe: "CWE-319", vulnerable: "\"http://api.shop.io/login\"", safe: "\"http://localhost:3000\"" },
  { title: ["TLS certificate checks turned off", "تعطيل فحص شهادات TLS"], pattern: "\\brejectUnauthorized\\s*:\\s*false|\\bverify\\s*=\\s*False\\b|ALLOW_ALL_HOSTNAME_VERIFIER", languages: ["any"], cwe: "CWE-295", vulnerable: "{ rejectUnauthorized: false }" },
  { title: ["Weak hash for passwords", "تجزئة ضعيفة لكلمات المرور"], pattern: "\\b(md5|sha1)\\s*\\(", languages: ["any"], cwe: "CWE-328", vulnerable: "md5($password)", safe: "password_hash($password, PASSWORD_DEFAULT)" },
  { title: ["Hard-coded password or key", "كلمة مرور أو مفتاح مكتوب في الكود"], pattern: "(?i)\\b(password|passwd|secret|api_?key|token)\\b\\s*[:=]\\s*[\"'][^\"'\\s]{6,}[\"']", languages: ["any"], cwe: "CWE-798", vulnerable: "password = \"Winter2024!\"", safe: "password = os.environ[\"DB_PASS\"]" },
  { title: ["Exported Android component", "مكوّن Android مُصدَّر"], pattern: "android:exported\\s*=\\s*\"true\"", languages: ["config"], cwe: "CWE-926", vulnerable: "<activity android:exported=\"true\">" },
  { title: ["Python eval/exec of input", "eval/exec في بايثون على المدخلات"], pattern: "\\b(eval|exec)\\s*\\(\\s*request\\.", languages: ["python"], cwe: "CWE-95", vulnerable: "eval(request.args['x'])" },
];

export const SNIPPETS: { label: Pair; text: string }[] = [
  { label: ["word start", "بداية كلمة"], text: "\\b" },
  { label: ["optional spaces", "مسافات اختيارية"], text: "\\s*" },
  { label: ["(", "("], text: "\\(" },
  { label: ["arguments up to )", "الوسائط حتى )"], text: "[^)]*" },
  { label: ["a name", "اسم"], text: "\\w+" },
  { label: ["a dotted name", "اسم بنقاط"], text: "[\\w.]+" },
  { label: ["a quote", "علامة اقتباس"], text: "[\"'`]" },
  { label: ["a string literal", "نص بين علامتي اقتباس"], text: "[\"'][^\"']*[\"']" },
  { label: ["a number", "رقم"], text: "\\d+" },
  { label: ["one of", "واحد من"], text: "(?:a|b)" },
  { label: ["not followed by", "لا يليه"], text: "(?!...)" },
  { label: ["a real dot", "نقطة حقيقية"], text: "\\." },
  { label: ["anything (short)", "أي شيء (أقصر ما يمكن)"], text: ".*?" },
  { label: ["= or :", "= أو :"], text: "\\s*[:=]\\s*" },
];

export const TIPS: Pair[] = [
  ["A rule is checked against one line at a time, after comments are removed. You do not need ^ or $ unless the position matters.", "تُطبَّق القاعدة على سطر واحد في كل مرة بعد حذف التعليقات. لا تحتاج ^ أو $ إلا إذا كان الموضع مهماً."],
  ["Start names with \\b and escape every real dot and bracket: \\bos\\.system\\s*\\(", "ابدأ الأسماء بـ \\b وهرّب كل نقطة وقوس حقيقي: \\bos\\.system\\s*\\("],
  ["Use \\s* wherever code may or may not have spaces.", "استخدم \\s* حيثما قد يحتوي الكود على مسافات أو لا."],
  ["Write the safe variant into 'Exclude': a line that matches the exclude pattern is never reported.", "اكتب الصيغة الآمنة في «الاستثناء»: السطر الذي يطابق نمط الاستثناء لا يُبلَّغ عنه أبداً."],
  ["Give at least two vulnerable and two safe examples. The checker proves the rule finds the first and ignores the second.", "أعطِ مثالين ضعيفين ومثالين آمنين على الأقل. يثبت المدقّق أن القاعدة تجد الأولى وتتجاهل الثانية."],
  ["Avoid nested repeats like (a+)+ or (\\w*)*: they can take forever on long lines, and the checker refuses them.", "تجنّب التكرار المتداخل مثل (a+)+ أو (\\w*)*: قد يستغرق وقتاً طويلاً جداً على الأسطر الطويلة ويرفضه المدقّق."],
  ["Prefer [^)]* or [^\"']* over .* — they stop where the argument or string ends.", "فضّل [^)]* أو [^\"']* على .* — فهي تتوقف عند نهاية الوسيط أو النص."],
  ["Try the rule on your own project before saving it: a rule that matches hundreds of lines is too broad.", "جرّب القاعدة على مشروعك قبل حفظها: القاعدة التي تطابق مئات الأسطر واسعة جداً."],
];
