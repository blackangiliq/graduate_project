"""Framework rules of the focused stacks: Kotlin (kotlin.yaml), Laravel (php.yaml), Express
and Next.js (javascript.yaml). Each rule is checked through the real engine on its own
examples, on realistic files of each stack, and for speed on long adversarial lines."""
from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from sca.cwe import canonical, info
from sca.engines import rules_engine, secrets, taint_lite
from sca.models import SEVERITY_RANK
from sca.walker import SourceFile, detect_language

PREFIXES = ("KT-", "PHP-LARAVEL-", "JS-EXPRESS-", "JS-NEXT-")
FILES = {"KT-": "kotlin.yaml", "PHP-LARAVEL-": "php.yaml", "JS-EXPRESS-": "javascript.yaml",
         "JS-NEXT-": "javascript.yaml"}
NEW_RULES = [r for r in rules_engine.all_rules(include_user=False) if r.id.startswith(PREFIXES)]
PATTERN_RULES = [r for r in NEW_RULES if r.kind == "pattern"]
# CWEs without a knowledge-base entry in sca/cwe.py (the finding keeps its own message and fix)
NO_KB_ENTRY = {"CWE-548"}

# Lines placed before and after an example: the input that a requires_taint rule needs, or
# the neighbouring line that a `near` rule needs.
CONTEXT = {
    "KT-SQLI-003": ('val sql = intent.getStringExtra("q")\nval statement = intent.getStringExtra("s")', ""),
    "KT-CMDI-002": ('val cmd = intent.getStringExtra("cmd")\nval input = intent.getStringExtra("in")', ""),
    "KT-WEBVIEW-002": ('val url = intent.getStringExtra("url")\nval target = intent.data?.toString()', ""),
    "JS-EXPRESS-XSS-001": ("const term = req.query.q;\nconst name = req.body.name;", ""),
    "JS-EXPRESS-CMDI-001": ("const file = req.query.file;\nconst cmd = req.body.cmd;", ""),
    "JS-EXPRESS-CMDI-002": ("const cmd = req.query.cmd;\nconst command = req.body.command;", ""),
    "JS-EXPRESS-PATH-001": ("const file = req.params.file;\nconst filePath = req.query.path;", ""),
    "JS-NEXT-SSRF-002": ("const target = request.nextUrl.searchParams.get('target')\n"
                         "const host = searchParams.get('host')", ""),
    "JS-NEXT-REDIRECT-002": ("const next = searchParams.get('next')\n"
                             "const target = request.nextUrl.searchParams.get('to')", ""),
    "JS-NEXT-CONFIG-001": ("module.exports = { images: { remotePatterns: [", "] } }"),
    "PHP-LARAVEL-SQLI-002": ("<?php\n$name = $request->input('name');\n$sort = $request->input('sort');", ""),
    "PHP-LARAVEL-PATH-002": ("<?php\n$name = $request->input('file');\n$path = $request->query('path');", ""),
    "PHP-LARAVEL-REDIRECT-002": ("<?php\n$url = $request->input('url');\n$next = request('next');", ""),
    "PHP-LARAVEL-CMDI-001": ("<?php\n$host = $request->input('host');\n$ref = $request->query('ref');", ""),
    "PHP-LARAVEL-SSRF-001": ("<?php\n$url = $request->input('url');", ""),
    "PHP-LARAVEL-CSRF-001": ("<?php\nclass VerifyCsrfToken extends Middleware\n{", "}"),
    "PHP-LARAVEL-CORS-001": ("<?php\nreturn [", "    'supports_credentials' => true,\n];"),
}


@pytest.fixture(autouse=True)
def own_rule_folder(tmp_path_factory, monkeypatch):
    """No learned rules, edits or exclusions of the user take part."""
    monkeypatch.setenv("SCA_LEARNED_DIR", str(tmp_path_factory.mktemp("learned")))


def example_paths(rule):
    """The files a rule's examples are scanned as."""
    files = " ".join(rule.files)
    if "blade" in files:
        return ["resources/views/search.blade.php"]
    if "cors.php" in files:
        return ["config/cors.php"]
    if "app.php" in files:
        return ["config/app.php"]
    if "next.config" in files:
        return ["next.config.js", "next.config.mjs"]
    if rule.id.startswith("KT-"):
        return ["app/src/main/kotlin/com/example/Example.kt"]
    if rule.id.startswith("PHP-"):
        return ["app/Http/Controllers/ExampleController.php"]
    if rule.id.startswith("JS-NEXT-"):
        return ["app/search/page.tsx", "app/api/items/route.ts"]
    return ["routes/app.js", "src/routes/app.ts"]


def source(rel: str, text: str) -> SourceFile:
    path = Path(rel)
    return SourceFile(path, rel, detect_language(path), text)


def lines_found(rule, rel: str, example: str):
    """1-based line of the example and the lines the rule reports, with the rule's context."""
    before, after = CONTEXT.get(rule.id, ("", ""))
    head = before.split("\n") if before else []
    text = "\n".join(head + [example] + (after.split("\n") if after else [])) + "\n"
    sf = source(rel, text)
    if rule.kind == "secret":
        found = secrets.scan_file(sf, [rule])
    else:
        found = rules_engine.scan_file(sf, rules=[rule])
    return len(head) + 1, {f.line for f in found if f.rule_id == rule.id}, found


# ------------------------------------------------------------------ rule format
def test_new_rules_are_loaded_from_their_files():
    assert len(PATTERN_RULES) >= 60
    for rule in NEW_RULES:
        prefix = next(p for p in PREFIXES if rule.id.startswith(p))
        assert rule.file == FILES[prefix], rule.id
        assert rule.origin == "builtin" and rule.enabled
    assert {r.languages[0] for r in NEW_RULES if r.id.startswith("KT-")} == {"kotlin"}


@pytest.mark.parametrize("rule", NEW_RULES, ids=lambda r: r.id)
def test_new_rule_is_complete(rule):
    assert re.fullmatch(r"(KT|PHP-LARAVEL|JS-EXPRESS|JS-NEXT)(-[A-Z]+)+-\d{3}", rule.id)
    assert rule.severity in SEVERITY_RANK and 0.3 <= rule.confidence <= 0.9
    assert re.fullmatch(r"CWE-\d+", rule.cwe) and canonical(rule.cwe) == rule.cwe
    assert rule.cwe in NO_KB_ENTRY or info(rule.cwe)["description"], rule.cwe
    assert rule.title and rule.message and rule.fix
    assert len(rule.examples_vulnerable) >= 2 and len(rule.examples_safe) >= 2
    for expression in (rule.pattern, rule.exclude, rule.near):
        if expression is not None:            # nothing like (a+)+ that can backtrack forever
            assert not re.search(r"\([^()]*[+*][^()]*\)[+*]", expression.pattern), rule.id


# ------------------------------------------------------------------ (1) own examples
@pytest.mark.parametrize("rule", NEW_RULES, ids=lambda r: r.id)
def test_examples_through_the_engine(rule):
    for rel in example_paths(rule):
        for example in rule.examples_vulnerable:
            line, found, findings = lines_found(rule, rel, example)
            assert line in found, (rule.id, rel, example)
            if rule.kind == "secret":         # the key is masked in what the report shows
                hit = next(f for f in findings if f.line == line)
                value = rule.pattern.search(example).group(1)
                assert value not in hit.snippet and value not in hit.context
        for example in rule.examples_safe:
            line, found, _ = lines_found(rule, rel, example)
            assert line not in found, (rule.id, rel, example)


@pytest.mark.parametrize("rule", [r for r in PATTERN_RULES if r.requires_taint or r.near],
                         ids=lambda r: r.id)
def test_context_rules_need_their_context(rule):
    """Without the traced input (requires_taint) or the neighbouring line (near) a vulnerable
    example is not reported, unless the example line carries that input or line itself."""
    rel = example_paths(rule)[0]
    taint_source = taint_lite.SOURCES[source(rel, "").rule_language]
    for example in rule.examples_vulnerable:
        own_source = taint_source.search(example)
        if rule.requires_taint and own_source:
            continue
        if rule.near is not None and rule.near.search(example):
            continue
        found = rules_engine.scan_file(source(rel, example + "\n"), rules=[rule])
        assert not found, (rule.id, example)


# ------------------------------------------------------------------ (2) realistic files
def new_ids(rel: str, text: str):
    found = rules_engine.scan_file(source(rel, text))
    return {(f.rule_id, f.line) for f in found if f.rule_id.startswith(PREFIXES)}


def expected(text: str):
    """(rule id, line) for each line that ends with a `<< RULE-ID` marker comment."""
    out = set()
    for number, line in enumerate(text.splitlines(), start=1):
        marker = re.search(r"<< ([A-Z][A-Z0-9-]+(?:\s*,\s*[A-Z][A-Z0-9-]+)*)", line)
        if marker:
            out |= {(rule_id.strip(), number) for rule_id in marker.group(1).split(",")}
    return out


KOTLIN_VULNERABLE = '''\
package com.example.notes

class NotesActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val web = WebView(this)
        web.loadUrl(intent.getStringExtra("page") ?: "about:blank") // << KT-WEBVIEW-001
        val link = intent.data?.toString()
        web.loadUrl(link!!) // << KT-WEBVIEW-002
        val pi = PendingIntent.getActivity(this, 0, Intent(ACTION_OPEN), 0) // << KT-INTENT-001
        registerReceiver(syncReceiver, IntentFilter(ACTION_SYNC), Context.RECEIVER_EXPORTED) // << KT-RECEIVER-001
        val resetCode = (1..6).map { digits.random() }.joinToString("") // << KT-RANDOM-001
        prefs.edit { putString("auth_token", resetCode) } // << KT-PREFS-001
    }

    fun search(db: SQLiteDatabase, title: String): Cursor {
        val where = "title = '$title'"
        val sql = "SELECT * FROM $TABLE_NOTES WHERE $where" // << KT-SQLI-002
        db.execSQL("DELETE FROM notes WHERE owner = '${account.name}'") // << KT-SQLI-001
        return db.rawQuery(sql, null)
    }

    fun lookup(db: SQLiteDatabase) {
        val term = intent.getStringExtra("term")
        val query = "SELECT * FROM notes WHERE body LIKE '%" + term + "%'"
        db.rawQuery(query, null) // << KT-SQLI-003
        val tool = intent.getStringExtra("tool")
        ProcessBuilder("sh", "-c", tool).start() // << KT-CMDI-002
    }

    fun restore(bytes: ByteArray) =
        ObjectInputStream(ByteArrayInputStream(bytes)).readObject() as Note // << KT-DESER-001

    fun ping(host: String) = Runtime.getRuntime().exec("ping -c 1 $host") // << KT-CMDI-001

    fun trustEveryone() {
        HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true } // << KT-TLS-001
    }
}

fun Application.module() {
    install(CORS) {
        anyHost() // << KT-KTOR-CORS-001
        allowHeader(HttpHeaders.Authorization)
        allowCredentials = true
    }
    install(Sessions) {
        cookie<UserSession>("SESSION") {
            cookie.secure = false // << KT-COOKIE-001
            cookie.httpOnly = false // << KT-COOKIE-002
        }
    }
    routing {
        get("/go") {
            val next = call.request.queryParameters["next"] ?: "/"
            call.respondRedirect(next) // << KT-KTOR-REDIRECT-001
        }
        get("/hello") {
            val name = call.parameters["name"]
            call.respondText("<h1>Hello $name</h1>", ContentType.Text.Html) // << KT-KTOR-XSS-001
        }
        get("/files") {
            call.respondFile(File("uploads/${call.parameters["name"]}")) // << KT-KTOR-PATH-001
        }
    }
}
'''

KOTLIN_SAFE = '''\
package com.example.notes

class NotesRepository(private val db: SQLiteDatabase) {
    fun find(title: String): Cursor =
        db.rawQuery("SELECT * FROM ${NotesContract.Entry.TABLE_NAME} WHERE title = ?", arrayOf(title))
    fun delete(id: Long) = db.execSQL("DELETE FROM $TABLE_NOTES WHERE id = ?", arrayOf(id))
    fun log(id: Long) = Log.d(TAG, "SELECT done for note $id")
}

class HelpActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val web = WebView(this)
        web.settings.javaScriptEnabled = false
        web.loadUrl("file:///android_asset/help.html")
        val open = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        registerReceiver(syncReceiver, IntentFilter(ACTION_SYNC), Context.RECEIVER_NOT_EXPORTED)
        val token = (1..32).map { chars.random(secureRandom.asKotlinRandom()) }.joinToString("")
        val delayMs = Random.nextLong(100, 500)
        encryptedPrefs.edit { putString("auth_token", token) }
        prefs.edit { putString("theme", "dark") }
        ProcessBuilder("ls", "-l", filesDir.path).start()
        val stream = ValidatingObjectInputStream(input)
    }
}

fun Application.module() {
    install(CORS) {
        allowHost("app.example.com", schemes = listOf("https"))
        allowCredentials = true
    }
    install(Sessions) {
        cookie<UserSession>("SESSION") {
            cookie.secure = true
            cookie.httpOnly = true
        }
    }
    routing {
        get("/login") { call.respondRedirect("/auth") }
        get("/hi") { call.respondHtml { body { h1 { +"Hello ${call.parameters["name"]}" } } } }
        get("/file") { call.respondFile(File("static", File(call.parameters["name"]!!).name)) }
        get("/text") { call.respondText("<h1>Welcome</h1>", ContentType.Text.Html) }
    }
}
'''

LARAVEL_CONTROLLER = '''\
<?php
namespace App\\Http\\Controllers;

class ReportController extends Controller
{
    public function index(Request $request)
    {
        $rows = DB::select("SELECT * FROM reports WHERE owner = '{$request->input('owner')}'"); // << PHP-LARAVEL-SQLI-001
        $sort = $request->input('sort');
        $items = Report::orderByRaw($sort)->get(); // << PHP-LARAVEL-SQLI-002
        return view('reports.index', compact('rows', 'items'));
    }

    public function store(Request $request)
    {
        $report = Report::create($request->all()); // << PHP-LARAVEL-MASS-001
        $file = $request->file('attachment');
        $file->move(public_path('uploads'), $file->getClientOriginalName()); // << PHP-LARAVEL-UPLOAD-001
        return redirect()->away($request->input('return_url')); // << PHP-LARAVEL-REDIRECT-001
    }

    public function download(Request $request)
    {
        return response()->download(storage_path('app/reports/' . $request->input('file'))); // << PHP-LARAVEL-PATH-001
    }

    public function export(Request $request)
    {
        $name = $request->query('name');
        $result = Process::run("tar czf /tmp/{$name}.tgz storage/reports"); // << PHP-LARAVEL-CMDI-001
        $hook = $request->input('callback');
        Http::post($hook, ['done' => true]); // << PHP-LARAVEL-SSRF-001
        echo "Exported " . $request->input('name'); // << PHP-LARAVEL-XSS-003
        $next = $request->input('next');
        return redirect($next); // << PHP-LARAVEL-REDIRECT-002
    }

    public function attachment(Request $request)
    {
        $path = $request->input('path');
        return Storage::download($path); // << PHP-LARAVEL-PATH-002
    }
}
'''

LARAVEL_CONTROLLER_SAFE = '''\
<?php
namespace App\\Http\\Controllers;

class ReportController extends Controller
{
    public function index(Request $request)
    {
        $rows = DB::select('SELECT * FROM reports WHERE owner = ?', [$request->input('owner')]);
        $items = Report::whereRaw('title LIKE ?', ['%' . $request->q . '%'])->orderBy('created_at')->get();
        return view('reports.index', compact('rows', 'items'));
    }

    public function store(StoreReportRequest $request)
    {
        $report = Report::create($request->validated());
        $validator = Validator::make($request->all(), ['title' => 'required']);
        $path = $request->file('attachment')->store('reports');
        $report->update($request->only(['title', 'body']));
        return redirect()->route('reports.show', $report);
    }

    public function download(Report $report)
    {
        return response()->download(storage_path('app/reports/' . basename($report->file)));
    }

    public function export(Request $request)
    {
        $name = $request->query('name');
        $result = Process::run(['tar', 'czf', '/tmp/export.tgz', 'storage/reports']);
        Http::post('https://hooks.example.com/reports', ['name' => $name]);
        return response()->json(['name' => $request->input('name')]);
    }
}
'''

BLADE = '''\
<h1>Results for {!! request('q') !!}</h1> {{-- << PHP-LARAVEL-XSS-001 --}}
<div class="bio">{!! $user->bio !!}</div> {{-- << PHP-LARAVEL-XSS-002 --}}
'''

BLADE_SAFE = '''\
<h1>Results for {{ request('q') }}</h1>
<div class="bio">{{ $user->bio }}</div>
{!! $users->links() !!}
{!! csrf_field() !!}
<input name="email" value="{{ old('email') }}">
'''

LARAVEL_CONFIG = {
    "config/cors.php": ("<?php\nreturn [\n    'paths' => ['api/*'],\n"
                        "    'allowed_origins' => ['*'], // << PHP-LARAVEL-CORS-001\n"
                        "    'supports_credentials' => true,\n];\n"),
    "config/app.php": ("<?php\nreturn [\n    'name' => env('APP_NAME', 'Laravel'),\n"
                       "    'debug' => true, // << PHP-LARAVEL-DEBUG-001\n"
                       "    'cipher' => 'AES-256-CBC',\n];\n"),
    "app/Http/Middleware/VerifyCsrfToken.php": (
        "<?php\nnamespace App\\Http\\Middleware;\n\n"
        "class VerifyCsrfToken extends Middleware\n{\n"
        "    protected $except = ['*']; // << PHP-LARAVEL-CSRF-001\n}\n"),
    "app/Models/User.php": "<?php\nclass User extends Model\n{\n"
                           "    protected $guarded = []; // << PHP-LARAVEL-MASS-002\n}\n",
}

LARAVEL_CONFIG_SAFE = {
    "config/cors.php": ("<?php\nreturn [\n    'allowed_origins' => ['*'],\n"
                        "    'supports_credentials' => false,\n];\n"),
    "config/app.php": ("<?php\nreturn [\n    'debug' => (bool) env('APP_DEBUG', false),\n"
                       "    'key' => env('APP_KEY'),\n];\n"),
    "app/Http/Middleware/VerifyCsrfToken.php": (
        "<?php\nclass VerifyCsrfToken extends Middleware\n{\n"
        "    protected $except = ['stripe/webhook', 'api/*'];\n}\n"),
    "app/Http/Middleware/EncryptCookies.php": (
        "<?php\nclass EncryptCookies extends Middleware\n{\n    protected $except = ['*'];\n}\n"),
    "app/Models/User.php": "<?php\nclass User extends Model\n{\n"
                           "    protected $fillable = ['name', 'email'];\n}\n",
    "database/seeders/DatabaseSeeder.php": "<?php\nModel::unguard();\n",
}

EXPRESS_VULNERABLE = '''\
const express = require('express');
const session = require('express-session');
const { exec } = require('child_process');
const app = express();

app.use(cors({ origin: true, credentials: true })); // << JS-EXPRESS-CORS-001
app.use(session({
  secret: 'keyboard cat', // << JS-EXPRESS-SESSION-001
  resave: true,
  saveUninitialized: true,
  cookie: { secure: false } // << JS-EXPRESS-SESSION-002
}));
app.use(express.static(__dirname)); // << JS-EXPRESS-STATIC-001
app.use('/ftp', serveIndex('ftp', { icons: true })); // << JS-EXPRESS-LISTING-001

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin); // << JS-EXPRESS-CORS-002
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.get('/ping', (req, res) => {
  const host = req.query.host;
  const cmd = `ping -c 1 ${host}`;
  exec(cmd, (err, out) => res.type('text').send(out)); // << JS-EXPRESS-CMDI-002
  spawn('sh', ['-c', `nslookup ${host}`]); // << JS-EXPRESS-CMDI-001
});

app.get('/hello', (req, res) => {
  const name = req.query.name;
  res.send(`<h1>Hello ${name}</h1>`); // << JS-EXPRESS-XSS-001
});

app.get('/page', (req, res) => res.render('page', req.query)); // << JS-EXPRESS-SSTI-001

app.get('/files/:name', (req, res) => {
  const file = req.params.name;
  res.sendFile(path.resolve('uploads/', file)); // << JS-EXPRESS-PATH-001
});

app.post('/login', async (req, res) => {
  const user = await User.findOne({ ...req.body }); // << JS-EXPRESS-NOSQL-001
  const token = jwt.sign({ id: user.id, role: user.role }, 'super-secret-key'); // << JS-EXPRESS-JWT-002
  res.cookie('token', token); // << JS-EXPRESS-COOKIE-001
  res.json({ ok: true });
});

app.get('/me', (req, res) => {
  jwt.verify(req.cookies.token, publicKey, (err, decoded) => res.json(decoded)); // << JS-EXPRESS-JWT-001
});
'''

EXPRESS_SAFE = '''\
const express = require('express');
const session = require('express-session');
const { execFile } = require('child_process');
const app = express();

app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' }
}));
app.use(express.static(path.join(__dirname, 'public')));
app.use((req, res, next) => {
  if (ALLOWED.has(req.headers.origin)) res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', String(req.query.host)], (err, out) => res.type('text').send(out));
});
app.get('/hello', (req, res) => res.render('hello', { name: req.query.name }));
app.get('/search', (req, res) => {
  const term = req.query.q;
  res.send(`<h1>Results for ${escapeHtml(term)}</h1>`);
  const match = /^[a-z]+$/.exec(term);
});
app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) }).exec();
  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
  res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.cookie('theme', 'dark');
  jwt.verify(token, publicKey, { algorithms: ['RS256'] }, (err, decoded) => res.json({ ok: !err }));
});
app.get('/download/:name', (req, res) => {
  const name = req.params.name;
  res.sendFile(path.join(__dirname, 'files', path.basename(name)));
});








const transporter = nodemailer.createTransport({ host: 'smtp.example.com', port: 587, secure: false });
'''

NEXT_ROUTE = '''\
import { NextRequest, NextResponse } from 'next/server'
import { cookies } from 'next/headers'

const admin = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!) // << JS-NEXT-SECRET-001

export async function GET(request: NextRequest) {
  const feed = await fetch(request.nextUrl.searchParams.get('feed')!) // << JS-NEXT-SSRF-001
  const host = request.nextUrl.searchParams.get('host')
  const status = await fetch(`http://${host}:8080/status`) // << JS-NEXT-SSRF-002
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM "Item" WHERE tag = '${request.nextUrl.searchParams.get('tag')}'`) // << JS-NEXT-SQLI-001
  cookies().set('session', await createSession()) // << JS-NEXT-COOKIE-001
  return NextResponse.json(rows, {
    headers: {
      'Access-Control-Allow-Origin': request.headers.get('origin') ?? '', // << JS-NEXT-CORS-001
      'Access-Control-Allow-Credentials': 'true',
    },
  })
}

export async function POST(request: NextRequest) {
  const next = request.nextUrl.searchParams.get('next')
  if (!next) return NextResponse.redirect(new URL(request.nextUrl.searchParams.get('fallback')!, request.url)) // << JS-NEXT-REDIRECT-001
  return NextResponse.redirect(new URL(next, request.url)) // << JS-NEXT-REDIRECT-002
}
'''

NEXT_ROUTE_SAFE = '''\
import { NextRequest, NextResponse } from 'next/server'
import { cookies } from 'next/headers'

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!)
const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get('id') ?? ''
  const res = await fetch(`https://api.example.com/items/${encodeURIComponent(id)}`)
  const rows = await prisma.$queryRaw`SELECT * FROM "Item" WHERE id = ${id}`
  cookies().set('session', await createSession(), { httpOnly: true, secure: true, sameSite: 'lax' })
  cookies().set('theme', 'dark')
  return NextResponse.json(await res.json(), {
    headers: { 'Access-Control-Allow-Origin': 'https://app.example.com', 'Access-Control-Allow-Credentials': 'true' },
  })
}

export async function POST(request: NextRequest) {
  return NextResponse.redirect(new URL('/dashboard', request.url))
}
'''

NEXT_PAGE = '''\
'use client'
export default function Search() {
  const searchParams = useSearchParams()
  const router = useRouter()
  return (
    <main>
      <div dangerouslySetInnerHTML={{ __html: searchParams.get('q') ?? '' }} /> {/* << JS-NEXT-XSS-001 */}
      <button onClick={() => router.push(router.query.returnUrl as string)}>Back</button> {/* << JS-NEXT-REDIRECT-001 */}
    </main>
  )
}
'''

NEXT_PAGE_SAFE = '''\
'use client'
export default function Search() {
  const searchParams = useSearchParams()
  const router = useRouter()
  return (
    <main>
      <p>Results for {searchParams.get('q')}</p>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(searchParams.get('q') ?? '') }} />
      <button onClick={() => router.push('/')}>Home</button>
    </main>
  )
}
'''

NEXT_CONFIG = '''\
module.exports = {
  images: {
    dangerouslyAllowSVG: true, // << JS-NEXT-CONFIG-002
    remotePatterns: [
      { protocol: 'https', hostname: '**' }, // << JS-NEXT-CONFIG-001
    ],
  },
  async headers() {
    return [{ source: '/api/:path*', headers: [
      { key: 'Access-Control-Allow-Origin', value: '*' }, // << JS-NEXT-CORS-002
    ] }]
  },
}
'''

NEXT_CONFIG_SAFE = '''\
module.exports = {
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: 'images.example.com' },
      { protocol: 'https', hostname: '**.cdn.example.com' },
    ],
  },
  async headers() {
    return [{ source: '/api/:path*', headers: [
      { key: 'Access-Control-Allow-Origin', value: 'https://app.example.com' },
    ] }]
  },
}
'''

VULNERABLE_FILES = [
    ("android/app/src/main/kotlin/com/example/notes/NotesActivity.kt", KOTLIN_VULNERABLE),
    ("app/Http/Controllers/ReportController.php", LARAVEL_CONTROLLER),
    ("resources/views/search.blade.php", BLADE),
    *LARAVEL_CONFIG.items(),
    ("server.js", EXPRESS_VULNERABLE),
    ("src/server.ts", EXPRESS_VULNERABLE),
    ("app/api/items/route.ts", NEXT_ROUTE),
    ("app/search/page.tsx", NEXT_PAGE),
    ("next.config.js", NEXT_CONFIG),
]
SAFE_FILES = [
    ("android/app/src/main/kotlin/com/example/notes/NotesRepository.kt", KOTLIN_SAFE),
    ("app/Http/Controllers/ReportController.php", LARAVEL_CONTROLLER_SAFE),
    ("resources/views/search.blade.php", BLADE_SAFE),
    *LARAVEL_CONFIG_SAFE.items(),
    ("server.js", EXPRESS_SAFE),
    ("app/api/items/route.ts", NEXT_ROUTE_SAFE),
    ("app/search/page.tsx", NEXT_PAGE_SAFE),
    ("next.config.js", NEXT_CONFIG_SAFE),
]


@pytest.mark.parametrize("rel, text", VULNERABLE_FILES, ids=[r for r, _ in VULNERABLE_FILES])
def test_realistic_vulnerable_files(rel, text):
    want = expected(text)
    assert want
    assert new_ids(rel, text) == want


@pytest.mark.parametrize("rel, text", SAFE_FILES, ids=[r for r, _ in SAFE_FILES])
def test_realistic_safe_files(rel, text):
    assert new_ids(rel, text) == set()


def test_every_new_pattern_rule_fires_in_a_realistic_file():
    covered = {rule_id for _, text in VULNERABLE_FILES for rule_id, _ in expected(text)}
    assert {r.id for r in PATTERN_RULES} <= covered


def test_laravel_app_key_is_reported_and_masked():
    key = "base64:" + "Qm9ndXNLZXlGb3JUZXN0aW5nT25seQ" + "=="       # made up, assembled here
    text = "<?php\nreturn [\n    'key' => '%s',\n    'cipher' => 'AES-256-CBC',\n];\n" % key
    found = [f for f in secrets.scan_file(source("config/app.php", text))
             if f.rule_id == "PHP-LARAVEL-SECRET-001"]
    assert [f.line for f in found] == [3] and key not in found[0].snippet
    assert not [f for f in secrets.scan_file(source("config/services.php", text))
                if f.rule_id == "PHP-LARAVEL-SECRET-001"]


def test_kotlin_files_get_java_and_kotlin_rules():
    sf = source("Crypto.kt", 'val md = MessageDigest.getInstance("MD5")\n'
                             'val obj = ObjectInputStream(input).readObject()\n')
    assert sf.rule_languages == ("java", "kotlin")
    ids = {(f.rule_id, f.line) for f in rules_engine.scan_file(sf)}
    assert {("JAVA-CRYPTO-001", 1), ("KT-DESER-001", 2)} <= ids
    java = source("Crypto.java", "Object o = new ObjectInputStream(in).readObject();\n")
    assert not {f.rule_id for f in rules_engine.scan_file(java) if f.rule_id.startswith("KT-")}


# ------------------------------------------------------------------ (3) speed
LENGTH = 20_000
GENERIC_UNITS = ["a(", "$x.", '"', "'", "`", "${", "{$", "{!!", "\\$", '"SELECT ', "SELECT ",
                 ", ", ",a", "a", " ", "(", "{", "[", "a.", "a,", "a:", "a=", "${a}", "$A", "a(b,",
                 '"$', "'$", "`${", "<a", "...", "'a',", '"a",', "->a", "::a(", "$a->", "a: true,",
                 "!!", "x\\"]


def fill(unit: str) -> str:
    return (unit * (LENGTH // len(unit) + 1))[:LENGTH]


def adversarial_lines(pattern: str):
    lines = [fill(unit) for unit in GENERIC_UNITS]
    for word in re.findall(r"[A-Za-z_]{3,}", pattern)[:10]:
        for unit in (word + " ", word + "(", word + '("', word + "('", word + "(`", word + "(x, ",
                     word + ": ", word + " = ", "." + word + "(", word + '("$x', word + "({ ...req.",
                     word + "(a, '", word + "($request->", word + ' = "SELECT $'):
            lines.append(fill(unit))
        lines.append(word + "(" + "a" * LENGTH)
        lines.append(word + '("' + "$" * LENGTH)
    return lines


@pytest.mark.parametrize("rule", NEW_RULES, ids=lambda r: r.id)
def test_expressions_are_fast_on_long_adversarial_lines(rule):
    lines = adversarial_lines(rule.pattern.pattern)
    for expression in (rule.pattern, rule.exclude, rule.near):
        if expression is None:
            continue
        for line in lines:
            began = time.perf_counter()
            expression.search(line)
            took = time.perf_counter() - began
            assert took < 0.1, (rule.id, expression.pattern[:60], line[:40], took)
