"""Taint-lite: a lightweight data-flow check for languages that have no AST engine.

The pattern rules look at one line. This module adds context: for a finding of an
injection-type rule it looks at the lines above it and asks whether a variable used on the
flagged line was assigned from user input.

    $name = $_POST['name'];                              <- source: $name becomes tainted
    $sql  = "SELECT * FROM users WHERE name = '$name'";  <- flagged line uses $name => traced

When the flow is traced the finding is marked ``tainted`` and its confidence rises. Nothing
is ever removed here: an untraced finding simply stays at its rule confidence.

It is a heuristic, not a real data-flow analysis: it works inside one file, looks at most
60 lines back, follows simple assignments, and knows a fixed list of sources and sanitizers.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Set

from ..cwe import FLOW_CWES, canonical
from ..models import Finding
from ..walker import SourceFile

WINDOW = 60
BOOST = 0.15

# weaknesses where "does user input reach this line?" is the right question
TAINT_CWES = FLOW_CWES

SOURCES: Dict[str, "re.Pattern[str]"] = {
    # Node.js, Express and Next.js (route handlers, server components, middleware)
    "javascript": re.compile(
        r"\breq(uest)?\.(query|params|body|headers|cookies)\b|\blocation\.(search|hash|href)\b"
        r"|\bdocument\.(URL|cookie|referrer)\b|\bURLSearchParams\b|\bprocess\.argv\b"
        r"|\b(req|request)\.nextUrl\.searchParams\b|\bsearchParams\.get\s*\("
        r"|\bawait\s+(req|request)\.(json|formData|text)\s*\(|\buseSearchParams\s*\("
        r"|\b(context|ctx)\.(query|params)\b"),
    # plain PHP and Laravel
    "php": re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input"
                      r"|\$request->(input|query|post|get|all|cookie|header|route|json)\s*\("
                      r"|\brequest\(\s*\)->(input|query|all|get)\s*\(|\brequest\(\s*['\"]"
                      r"|\b(Request|Input)::(input|get|query|all)\s*\("),
    "java": re.compile(
        r"\.getParameter(Values|Map|Names)?\s*\(|\.getHeaders?\s*\(|\.getHeaderNames\s*\("
        r"|\.getCookies\s*\(|\b\w*[cC]ookie\w*\.getValue\s*\(|\.getQueryString\s*\("
        r"|\.getRequestURI\s*\(|\.getPathInfo\s*\(|\.getReader\s*\("
        r"|@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@CookieValue"
        r"|\.getInputStream\s*\("
        # Android (Java and Kotlin): intent extras, deep-link URIs, typed text
        r"|\.get(String|Int|Long|Boolean|Parcelable|Serializable|Bundle|CharSequence)Extra\s*\("
        r"|\bintent\.(data|extras|dataString)\b|\.getQueryParameter\s*\(|\.getDataString\s*\("
        r"|\b\w*(EditText|editText)\w*\.text\b|\.getText\s*\(\s*\)\.toString\s*\("
        # Ktor (Kotlin servers): route and query parameters, received bodies
        r"|\bcall\.(parameters|request\.queryParameters|request\.headers|request\.cookies)\b"
        r"|\bcall\.receive(Parameters|Text|Multipart)?\s*[<(]"),
    # Flutter: text typed into a field, deep links and route parameters, push messages,
    # the page URL on the web, console input, and requests to a Dart server (shelf, dart:io)
    "dart": re.compile(
        r"\b\w*([Cc]ontroller|[Cc]trl)\.text\b|\bUri\.base\b|\.queryParameters(All)?\b"
        r"|\.pathParameters\b|\.pathSegments\b"
        r"|\bsettings\??\.arguments\b|\b(getInitialLink|getInitialUri|getInitialAppLink"
        r"|getLatestLink|getLatestAppLink|uriLinkStream|linkStream|stringLinkStream|appLinks)\b"
        r"|\bstdin\.readLineSync\s*\(|\bstate\.(uri|params|queryParams)\b|\bGoRouterState\b"
        r"|\bRemoteMessage\b|\bmessage\.data\b|\bwindow\.location\.(href|search|hash)\b"
        r"|\b(req|request)\.(uri|url|requestedUri|headers|readAsString)\b"),
}
# Sanitizers that only one language has; SANITIZERS below applies to every language
LANGUAGE_SANITIZERS: Dict[str, "re.Pattern[str]"] = {
    "dart": re.compile(r"\b(int|double|num)\.tryParse\b|\bUri\.encode(Query)?Component\b"
                       r"|\bhtmlEscape\.convert\b|\bHtmlEscape\b"),
}
SANITIZERS = re.compile(
    r"htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|intval|\(int\)|parseInt"
    r"|parseFloat|Number\(|encodeURIComponent|escapeHtml|sanitize|basename|Integer\.parseInt"
    r"|Long\.parseLong|\.toInt(OrNull)?\(|int\.Parse"
    r"|DOMPurify|Encode\.for|encodeFor[A-Z]\w*\(|htmlEscape|escapeXml|escapeEcmaScript"
    r"|\.getName\(\)|FilenameUtils\.getName|prepare\("
    r"|real_escape_string|pg_escape_(string|literal)|->quote\(|PDO::quote|esc_sql",
    re.IGNORECASE)
SOURCE_BASE = re.compile(
    r"^\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)$"
    r"|(^|\.)(query|params|body|headers|cookies|args|form|argv)$")
IDENT = re.compile(r"\$?[A-Za-z_]\w*")
ASSIGN = re.compile(  # a TypeScript type is skipped: let criteria: any = req.query.q
    r"((?:\$?[A-Za-z_]\w*\s*,\s*)*\$?[A-Za-z_]\w*)(?:\s*:\s*[\w.<>\[\]|? ]+?)?"
    r"\s*(?::=|\+=|\.=|=)(?![=>~])\s*(.+)")
DESTRUCTURE = re.compile(r"\{\s*([\w\s,:$]+)\}\s*=(?!=)\s*(.+)")
KEYWORDS = {"if", "else", "for", "while", "return", "const", "let", "var", "new", "function",
            "echo", "print", "true", "false", "null", "nil", "this", "self", "String", "int",
            "char", "void", "public", "private", "static", "final", "await", "async"}
# Keywords of one language only: they are never variable names there
LANGUAGE_KEYWORDS: Dict[str, Set[str]] = {"dart": KEYWORDS | {"late", "required", "dynamic"}}


def strip_lookups(text: str) -> str:
    """Blank the content of ``table[...]`` when ``table`` is not itself a request object.

    ``$pages[$_GET['page']]`` reads a value from a fixed table: the result is chosen by the
    user but not written by the user, so it is not treated as user input.

    A bracket inside a string literal is text, not a lookup: in
    ``"/Employee[@id='" + id + "']"`` the variable between the brackets stays visible."""
    out: List[str] = []
    i = 0
    quote = ""                       # the quote character of the literal we are inside
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == "[":
            base = re.search(r"(\$?[\w.]+)$", "".join(out))
            depth, j = 1, i + 1
            while j < len(text) and depth:
                depth += {"[": 1, "]": -1}.get(text[j], 0)
                j += 1
            if base and not SOURCE_BASE.search(base.group(1)) and depth == 0:
                out.append("[]")
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out)


# A Spring handler parameter filled from the request is user input from the first line.
REQUEST_PARAMETER = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b(?:\([^)]*\))?\s+"
    r"(?:final\s+)?[\w.<>\[\]?, ]+?\s+(\w+)\s*[,)]")
INTERPOLATION = re.compile(r"\$\{([^}]*)\}|#\{([^}]*)\}|\{(\$[^}]*)\}|(\$[A-Za-z_]\w*)")
DART_NAME = re.compile(r"[A-Za-z_]\w*")
DART_MAX_DEPTH = 8                   # ${ ... } holes nested deeper are read as plain words


def code_only(text: str, language: str = "") -> str:
    """The line with the words of its string literals removed. A literal is text, not
    variables: ``out.print("Missing url parameter")`` mentions no variable ``url``. What a
    string interpolates stays: "$name", "{$name}", `${name}`, "#{name}".
    In Dart both quotes interpolate ('$name', "${expr}") unless the string is raw (r'...')."""
    if language == "dart":
        return _dart_code_only(text)
    out: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch not in "\"'`":
            out.append(ch)
            i += 1
            continue
        j = i + 1
        while j < len(text) and text[j] != ch:
            j += 2 if text[j] == "\\" else 1
        literal = text[i + 1:j]
        if ch != "'":                               # single quotes interpolate nothing
            holes = [next(g for g in m.groups() if g is not None)
                     for m in INTERPOLATION.finditer(literal)]
            out.append(" " + " ".join(holes) + " ")
        else:
            out.append(" ")
        i = j + 1
    return "".join(out)


def _dart_code_only(text: str, depth: int = 0) -> str:
    """code_only for Dart. A hole gives the bare name ('$name' -> name) or its expression
    ('${user.name}' -> user.name), so it can be compared with assigned names."""
    out: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch not in "\"'":
            out.append(ch)
            i += 1
            continue
        before = out[-2][-1:] if len(out) > 1 else ""
        raw = bool(out) and out[-1] == "r" and not (before.isalnum() or before == "_")
        if raw:
            out.pop()                                   # the r of r'...' is not a name
        quote = ch * 3 if text.startswith(ch * 3, i) else ch
        j = i + len(quote)
        holes: List[str] = []
        while j < len(text) and not text.startswith(quote, j):
            if raw or text[j] not in "\\$":
                j += 1
            elif text[j] == "\\":
                j += 2
            elif text.startswith("${", j):
                end = _closing_brace(text, j + 2)
                hole = text[j + 2:end]
                holes.append(_dart_code_only(hole, depth + 1) if depth < DART_MAX_DEPTH else hole)
                j = end + 1
            else:
                name = DART_NAME.match(text, j + 1)
                if name:
                    holes.append(name.group(0))
                j = name.end() if name else j + 1
        out.append(" " + " ".join(holes) + " ")
        i = j + len(quote)
    return "".join(out)


def _closing_brace(text: str, start: int) -> int:
    """Where the ${ ... } hole that starts at ``start`` ends: the index of its closing brace,
    or the end of the text. Braces inside the hole's own string literals do not count."""
    level, quote = 1, ""
    for j in range(start, len(text)):
        ch = text[j]
        if quote:
            if ch == quote and text[j - 1] != "\\":
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "{":
            level += 1
        elif ch == "}":
            level -= 1
            if not level:
                return j
    return len(text)


def _keywords(language: str) -> Set[str]:
    return LANGUAGE_KEYWORDS.get(language, KEYWORDS)


def _language(sf: SourceFile) -> str:
    """The language whose string syntax applies: Kotlin shares the Java rules, but its
    string templates interpolate like Dart's ("$name", "${expr}")."""
    return sf.language if sf.language == "kotlin" else sf.rule_language


def _idents(text: str, language: str = "") -> Set[str]:
    code = code_only(text, language)
    if language == "kotlin":           # "...$name..." interpolates the variable name
        code = code.replace("$", " ")
    return {m.group(0) for m in IDENT.finditer(code)} - _keywords(language)


def _sanitized(text: str, language: str) -> bool:
    own = LANGUAGE_SANITIZERS.get(language)
    return bool(SANITIZERS.search(text) or (own is not None and own.search(text)))


def tainted_names(sf: SourceFile, line: int, source: "re.Pattern[str]") -> Set[str]:
    """Names assigned (directly or through other names) from a source in the lines above."""
    tainted: Set[str] = set()
    for number in range(max(1, line - WINDOW), line):
        if sf.is_comment(number):
            continue
        text = sf.lines[number - 1]
        if sf.rule_language == "java":         # Spring: @RequestParam String query
            tainted.update(m.group(1) for m in REQUEST_PARAMETER.finditer(text))
        match = DESTRUCTURE.search(text)
        if match:
            names = [n.split(":")[-1].strip() for n in match.group(1).split(",")]
        else:
            match = ASSIGN.search(text)
            if not match:
                continue
            names = [n.strip() for n in match.group(1).split(",")]
        rhs = strip_lookups(match.group(2))
        if _sanitized(rhs, sf.rule_language):
            tainted.difference_update(names)      # re-assigned from a sanitized value
            continue
        if source.search(rhs) or (_idents(rhs, _language(sf)) & tainted):
            tainted.update(n for n in names if n and n not in _keywords(sf.rule_language))
    return tainted


def is_traced(sf: SourceFile, line: int) -> bool:
    source = SOURCES.get(sf.rule_language)
    if source is None or not 1 <= line <= len(sf.lines):
        return False
    text = sf.lines[line - 1]
    if _sanitized(text, sf.rule_language):
        return False
    stripped = strip_lookups(text)
    if source.search(stripped):
        return True
    return bool(_idents(stripped, _language(sf)) & tainted_names(sf, line, source))


def apply(findings: Iterable[Finding], by_rel: Dict[str, SourceFile]) -> int:
    """Mark pattern findings whose input can be traced. Returns how many were traced."""
    traced = 0
    for finding in findings:
        if finding.tainted or not set(finding.engines) & {"rules", "learned"}:
            continue
        if canonical(finding.cwe) not in TAINT_CWES:
            continue
        sf = by_rel.get(finding.file)
        if sf is None or not is_traced(sf, finding.line):
            continue
        finding.tainted = True
        finding.confidence = min(0.95, finding.confidence + BOOST)
        traced += 1
    return traced
