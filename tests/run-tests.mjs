#!/usr/bin/env node
// leakguard test suite: builds a vulnerable and a secure demo project + server in a temp dir,
// then checks scan.mjs, probe.mjs, the hooks, browser-check.mjs, the CLI, export-rules and the installer.
// All fake secrets are generated at runtime, so this file contains no secret-looking literals.
// Usage: node tests/run-tests.mjs [--keep]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes, createHmac } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const scripts = path.join(here, '..', 'skills', 'leakguard', 'scripts');
const P = await import(pathToFileURL(path.join(scripts, 'lib', 'patterns.mjs')).href);
const KEEP = process.argv.includes('--keep');

let passed = 0;
let failed = 0;
function check(name, cond, detail = '') {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failed++; console.log(`  FAIL ${name}${detail ? `\n       ${detail}` : ''}`); }
}

// ---------- fake secrets (runtime only) ----------

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function rand(n, alphabet = ALNUM) {
  for (;;) {
    let s = '';
    for (const b of randomBytes(n)) s += alphabet[b % alphabet.length];
    s = `${s.slice(0, -2)}${randomBytes(1)[0] % 10}${s.slice(-1)}`;
    if (!P.isPlaceholder(s)) return s;
  }
}
const fake = {
  openai: () => ['sk', 'proj', rand(48)].join('-'),
  stripe: () => ['sk', 'live', rand(28)].join('_'),
  aws: () => ['AK', 'IA', rand(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')].join(''),
  github: () => ['gh', 'p_', rand(36)].join(''),
};
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function signJwt(payload, secret) {
  const h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64(payload);
  return `${h}.${p}.${createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')}`;
}
function verifyJwt(token, secret, { acceptNone = false } = {}) {
  try {
    const [h, p, s] = String(token).split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString());
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (acceptNone && String(header.alg).toLowerCase() === 'none') return payload;
    if (header.alg !== 'HS256') return null;
    if (createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url') !== s) return null;
    if (payload.exp && payload.exp * 1000 < Date.now()) return null;
    return payload;
  } catch { return null; }
}
const SUPA_REF = 'abcdefghijklmnopqrst';
const supaJwt = (role) => signJwt({ iss: 'supabase', ref: SUPA_REF, role, iat: 1700000000, exp: 2000000000 }, rand(40));

// ---------- helpers ----------

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'leakguard-test-'));
function writeTree(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const f = path.join(root, rel);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, content);
  }
}
const git = (cwd, ...args) => execFileSync('git', args, { cwd, stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8' });
function gitInit(cwd) {
  git(cwd, 'init', '-q');
  git(cwd, 'config', 'user.email', 'test@example.test');
  git(cwd, 'config', 'user.name', 'leakguard test');
  git(cwd, 'config', 'commit.gpgsign', 'false');
}

// hooks keep their session log here; the test projects live in the temp folder, so allow it
const TEST_ENV = { LEAKGUARD_STATE_DIR: path.join(tmp, 'state'), LEAKGUARD_ALLOW_TMP: '1' };
function run(script, args, { input, env } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(scripts, script), ...args], { env: { ...process.env, ...TEST_ENV, ...env } });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('close', (code) => resolve({ code, out, err }));
    if (input !== undefined) child.stdin.end(input); else child.stdin.end();
  });
}
const ids = (report) => new Set(report.findings.map((f) => f.id));

// ---------- 1. pattern unit checks ----------

console.log('\npatterns');
{
  const k = fake.openai();
  check('finds an OpenAI-style key', P.findSecrets(`const k = "${k}"`).some((s) => s.id === 'openai-style-key'));
  check('ignores CSS class names starting with sk-', !P.findSecrets('class="sk-skeleton-loader-wrapper-container"').length);
  check('ignores obvious placeholders', !P.findSecrets(`OPENAI_API_KEY=${['sk', 'your-key-here-xxxxxxxxxxxxxxxx'].join('-')}`).length);
  const g = ['AI', 'za', rand(35, `${ALNUM}_-`)].join('');
  check('Google key near "gemini" is a secret', P.findSecrets(`fetch("https://generativelanguage.googleapis.com/v1/models/gemini:generate?key=${g}")`).some((s) => s.id === 'google-ai-key' && s.kind === 'secret'));
  check('plain Google key is "review"', P.findSecrets(`apiKey: "${g}"`).some((s) => s.id === 'google-api-key' && s.kind === 'review'));
  check('service_role JWT is critical', P.findSecrets(supaJwt('service_role')).some((s) => s.id === 'supabase-service-role' && s.kind === 'secret'));
  check('anon JWT is public', P.findSecrets(supaJwt('anon')).every((s) => s.kind === 'public'));
  check('VITE_OPENAI_API_KEY is a client secret', P.classifyEnvName('VITE_OPENAI_API_KEY').kind === 'secret');
  check('NEXT_PUBLIC_SUPABASE_ANON_KEY is public', P.classifyEnvName('NEXT_PUBLIC_SUPABASE_ANON_KEY').kind === 'public');
  check('VITE_RECAPTCHA_SECRET_KEY is a client secret', P.classifyEnvName('VITE_RECAPTCHA_SECRET_KEY').kind === 'secret');
  check('NEXT_PUBLIC_GOOGLE_MAPS_API_KEY is public', P.classifyEnvName('NEXT_PUBLIC_GOOGLE_MAPS_API_KEY').kind === 'public');
  check('OPENAI_API_KEY is not client-exposed', !P.classifyEnvName('OPENAI_API_KEY').client);
  check('weak secret supersecretkey', P.isWeakSecret('supersecretkey') && !P.isWeakSecret(rand(32)));
  check('"test" alone is not flagged as weak when assigned', !P.isWeakSecret('test'));
  const weakJwt = signJwt({ sub: '1', role: 'user' }, 'supersecretkey');
  check('cracks a JWT signed with supersecretkey', P.crackWeakJwt(weakJwt) === 'supersecretkey');
  check('does not crack a JWT with a random secret', P.crackWeakJwt(signJwt({ sub: '1' }, rand(40))) === null);
  check('express-session "keyboard cat" is flagged', P.findWeakSecretAssignments("app.use(session({ secret: 'keyboard cat' }))").length === 1);
  check('env fallback literal is flagged', P.findWeakSecretAssignments("const s = process.env.JWT_SECRET || 'dev-secret'").some((w) => w.id === 'secret-fallback-literal'));
  check('PORT fallback is not flagged', !P.findWeakSecretAssignments("const port = process.env.PORT || '3000'").length);
  check('sensitive file: .env', P.sensitiveFileReason('.env') === 'env file');
  check('sensitive file: Windows path to .env.local', P.sensitiveFileReason(['C:', 'proj', '.env.local'].join('\\')) === 'env file');
  check('sensitive file: .env.example is fine', P.sensitiveFileReason('.env.example') === null);
  check('sensitive file: .claude/settings.local.json (backslashes)', !!P.sensitiveFileReason(['x', '.claude', 'settings.local.json'].join('\\')));
  const pii = P.analyzeJson([{ first_name: 'A', last_name: 'B', email: 'a@b.pl' }, { last_name: 'C', email: 'c@d.pl', password_hash: 'x' }]);
  check('analyzeJson counts records and sensitive fields', pii.records === 2 && pii.sensitive.includes('password_hash'));
  check('maskPII hides emails', P.maskPII('jan.kowalski@gmail.com') === 'j***@g***.com');
  check('VITE_GEMINI_KEY (no "API" in the name) is a secret', P.assessClientEnv('VITE_GEMINI_KEY', '').verdict === 'secret');
  check('VITE_OPENAI_BASE_URL is not a secret', P.assessClientEnv('VITE_OPENAI_BASE_URL', 'https://proxy.example').verdict === 'ok');
  check('VITE_API_KEY holding a Google key is "review", not a secret', P.assessClientEnv('VITE_API_KEY', g).verdict === 'review');
  check('VITE_API_KEY holding a random value is a secret', P.assessClientEnv('VITE_API_KEY', rand(32)).verdict === 'secret');
  check('generic key inside a Firebase config is "review"', P.findClientEnvUsage('initializeApp({ apiKey: import.meta.env.VITE_API_KEY, authDomain: "x.firebaseapp.com" })')[0].kind === 'review');
  check('generic key sent as a header is a secret', P.findClientEnvUsage('fetch(u, { headers: { Authorization: import.meta.env.VITE_API_KEY } })')[0].kind === 'secret');
  const gi = '.env\n.env.*\n!.env.example\n.claude/\n*.pem\n';
  check('ignoredBy: .env, nested .env.local, .claude/, *.pem', ['.env', 'app/.env.local', '.claude/settings.local.json', 'certs/k.pem'].every((f) => P.ignoredBy(gi, f)));
  check('ignoredBy: negation keeps .env.example, src not ignored', !P.ignoredBy(gi, '.env.example') && !P.ignoredBy(gi, 'src/app.js'));
  check('isLocalHost: localhost, 127.0.0.1, *.test, 192.168.x', ['localhost', '127.0.0.1', 'shop.test', '192.168.1.20', '[::1]'].every(P.isLocalHost));
  check('isLocalHost: public hosts are not local', !['example.com', '8.8.8.8', 'shop.test.example.com'].some(P.isLocalHost));
  check('isSafePath: skips logout/delete/pay, keeps /account', !P.isSafePath('http://x/logout') && !P.isSafePath('http://x/account/delete') && !P.isSafePath('http://x/api/pay') && P.isSafePath('http://x/account'));
}

// ---------- 2. static scan ----------

console.log('\nscan.mjs – vulnerable project');
const vuln = path.join(tmp, 'vulnerable');
const vulnKey = fake.openai();
{
  writeTree(vuln, {
    'package.json': JSON.stringify({ name: 'vuln-shop', version: '1.0.0', dependencies: { react: '^19.0.0', '@supabase/supabase-js': '^2.0.0' }, devDependencies: { vite: '^7.0.0' } }, null, 2),
    '.env': `VITE_OPENAI_API_KEY=${vulnKey}\nVITE_SUPABASE_URL=https://${SUPA_REF}.supabase.co\nVITE_SUPABASE_SERVICE_ROLE_KEY=${supaJwt('service_role')}\n`,
    '.env.example': `STRIPE_SECRET_KEY=${fake.stripe()}\n`,
    'src/App.jsx': "const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });\nexport default function App() { return null; }\n",
    'src/lib/supabase.js': "import { createClient } from '@supabase/supabase-js';\nexport const sb = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);\n",
    'server/index.js': [
      "const JWT_SECRET = 'supersecretkey';",
      "const sessionSecret = process.env.SESSION_SECRET || 'dev-secret';",
      'app.use(cors({ origin: true, credentials: true }));',
      "app.post('/api/checkout', (req, res) => { const total = req.body.price * req.body.qty; res.json({ total }); });",
      "const user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256', 'none'], ignoreExpiration: true });",
    ].join('\n'),
    'dist/index.html': '<!doctype html><script type="module" src="/assets/index.js"></script>',
    'dist/assets/index.js': `const k="${vulnKey}";fetch("/api/customers");\n//# sourceMappingURL=index.js.map`,
    'dist/assets/index.js.map': JSON.stringify({ version: 3, sources: ['src/App.jsx'], sourcesContent: ['secret code'], mappings: '' }),
    'public/customers.json': JSON.stringify([{ first_name: 'Anna', last_name: 'Nowak', email: 'anna@firma.pl', phone: '500100200' }, { first_name: 'Jan', last_name: 'Kowal', email: 'jan@firma.pl', phone: '500100300' }]),
    'supabase/migrations/001_init.sql': [
      'create table public.customers (id uuid primary key, email text, phone text);',
      'create table public.orders (id uuid primary key, user_id uuid, total int);',
      'alter table public.orders enable row level security;',
      'create policy "read orders" on public.orders for select using (true);',
    ].join('\n'),
    'firestore.rules': "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
    '.claude/settings.local.json': JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${fake.openai()}" https://api.openai.com/v1/models)`] } }, null, 2),
  });
  gitInit(vuln);
  git(vuln, 'add', '-f', '.env', 'package.json');
  const r = await run('scan.mjs', [vuln, '--json']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('scan produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    const got = ids(report);
    check('exit code 2 (critical)', r.code === 2, `exit ${r.code}`);
    for (const id of ['client-env-secret', 'client-env-secret-usage', 'openai-style-key', 'service-role-in-client', 'source-maps-in-build',
      'weak-secret', 'secret-fallback-literal', 'cors-reflect-credentials', 'client-trusted-price', 'table-without-rls', 'rls-policy-true',
      'firebase-rules-open', 'example-stripe-secret-key', 'tracked-sensitive-file', 'secret-in-claude-settings', 'sensitive-file-not-ignored', 'pii-json-public',
      'jwt-alg-none', 'jwt-ignore-expiration']) {
      check(`finds ${id}`, got.has(id), `got: ${[...got].join(', ')}`);
    }
    check('evidence never contains the full key', !r.out.includes(vulnKey));
  }
}

console.log('\nscan.mjs – secure project');
const secure = path.join(tmp, 'secure');
{
  writeTree(secure, {
    'package.json': JSON.stringify({ name: 'secure-shop', private: true, dependencies: { express: '^5.0.0', react: '^19.0.0', '@supabase/supabase-js': '^2.0.0' }, devDependencies: { vite: '^7.0.0' } }, null, 2),
    '.gitignore': '.env\n.env.*\n!.env.example\n.claude/settings.local.json\n*.pem\nnode_modules\n',
    '.env': `OPENAI_API_KEY=${fake.openai()}\nJWT_SECRET=${rand(64)}\nVITE_SUPABASE_URL=https://${SUPA_REF}.supabase.co\nVITE_SUPABASE_ANON_KEY=${supaJwt('anon')}\n`,
    '.env.example': `OPENAI_API_KEY=${['sk', 'your-key-here'].join('-')}\nJWT_SECRET=\nVITE_SUPABASE_URL=https://your-project.supabase.co\nVITE_SUPABASE_ANON_KEY=\n`,
    'src/App.jsx': "export default function App() { const go = () => fetch('/api/describe', { method: 'POST' }); return null; }\n",
    'src/lib/supabase.js': "import { createClient } from '@supabase/supabase-js';\nexport const sb = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\n",
    'server/index.js': [
      'const JWT_SECRET = process.env.JWT_SECRET;',
      "if (!JWT_SECRET) throw new Error('JWT_SECRET missing');",
      "app.use(cors({ origin: ['https://shop.example'], credentials: true }));",
      "app.post('/api/checkout', async (req, res) => { const product = await db.product.find(req.body.productId); res.json({ total: product.price * qty(req.body.qty) }); });",
    ].join('\n'),
    'dist/index.html': '<!doctype html><script type="module" src="/assets/index.js"></script>',
    'dist/assets/index.js': `const a="${supaJwt('anon')}";fetch("/api/products");`,
    'supabase/migrations/001_init.sql': [
      'create table public.customers (id uuid primary key, user_id uuid references auth.users, email text);',
      'create table private.audit_log (id bigint, note text);',
      'alter table public.customers enable row level security;',
      'create policy "own row" on public.customers for select using (auth.uid() = user_id);',
    ].join('\n'),
    'firestore.rules': "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /orders/{id} {\n      allow read: if request.auth != null && resource.data.userId == request.auth.uid;\n    }\n  }\n}\n",
  });
  gitInit(secure);
  git(secure, 'add', '.');
  const r = await run('scan.mjs', [secure, '--json']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('scan produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    check('no critical/high findings', report.counts.critical === 0 && report.counts.high === 0, report.findings.map((f) => `${f.severity} ${f.id} ${f.file}`).join('; '));
    check('exit code 0', r.code === 0, `exit ${r.code}`);
  }
}

console.log('\nscan.mjs – new project before git init');
{
  const fresh = path.join(tmp, 'fresh');
  writeTree(fresh, {
    'package.json': JSON.stringify({ name: 'fresh-site', version: '1.0.0' }),
    '.gitignore': 'node_modules\n',
    '.env': `OPENAI_API_KEY=${fake.openai()}\n`,
    'index.js': 'console.log(1);\n',
  });
  let r = JSON.parse((await run('scan.mjs', [fresh, '--json'])).out);
  check('warns that .env is not covered by .gitignore yet', ids(r).has('sensitive-file-not-ignored'), [...ids(r)].join(', '));
  check('warns that npm publish would ship .env', ids(r).has('npm-publish-risk'), [...ids(r)].join(', '));
  fs.writeFileSync(path.join(fresh, '.gitignore'), 'node_modules\n.env\n');
  r = JSON.parse((await run('scan.mjs', [fresh, '--json'])).out);
  check('no warning once .gitignore covers .env (git and npm)', !ids(r).has('sensitive-file-not-ignored') && !ids(r).has('npm-publish-risk'), [...ids(r)].join(', '));
}

// ---------- 3. probe against running servers ----------

const CANARY = { first: 'Bartosz', last: 'Kanarek-B', email: 'bartosz.b@example.test', phone: '+48 500 000 002', note: 'KANAREK-B-ORDER-7Q2' };
const customers = [
  { id: 1, first_name: 'Anna', last_name: 'Testowa-A', email: 'anna.a@example.test', phone: '+48 500 000 001' },
  { id: 2, first_name: CANARY.first, last_name: CANARY.last, email: CANARY.email, phone: CANARY.phone },
];
const orders = { 1041: { id: 1041, userId: 1, item: 'Miód lipowy', note: 'A order' }, 1042: { id: 1042, userId: 2, item: 'Miód gryczany', note: CANARY.note, customer: customers[1] } };

function listen(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}
function readBody(req) {
  return new Promise((resolve) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => resolve(b)); });
}
const cookieOf = (req, name) => (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name}=`))?.slice(name.length + 1);
const PRODUCT_PRICE = 39;
// records the write tests may change: B's note and message
const writeData = () => ({ notes: { 5: { id: 5, userId: 2, text: 'B private note' } }, messages: { 77: { id: 77, userId: 2, text: `message for ${CANARY.last}` } }, profiles: {}, orders: [] });

// Vulnerable: leaks everything a vibe-coded app typically leaks.
const vulnJwtSecret = 'supersecretkey';
const vulnW = writeData();
const vulnServer = await listen(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const base = { 'X-Powered-By': 'Express', 'Access-Control-Allow-Origin': req.headers.origin || '*', 'Access-Control-Allow-Credentials': 'true' };
  const json = (code, data) => { res.writeHead(code, { ...base, 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); };
  const user = verifyJwt((req.headers.authorization || '').replace(/^Bearer /, '') || cookieOf(req, 'session'), vulnJwtSecret, { acceptNone: true });
  const p = url.pathname;
  if (/delete|logout/.test(p)) vulnServer.unsafeHits = (vulnServer.unsafeHits || 0) + 1; // the probe must never call these
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && p !== '/api/login') vulnServer.writes = (vulnServer.writes || 0) + 1;
  // write endpoints, built the vibe-coded way: body parsed whatever the content type, no ownership checks
  const body = async () => { try { return JSON.parse(await readBody(req) || '{}'); } catch { return {}; } };
  if (p === '/api/me' && req.method === 'PATCH') {
    if (!user) return json(401, { error: 'login' });
    vulnW.profiles[user.sub] = { ...(vulnW.profiles[user.sub] || { id: user.sub, email: user.email }), ...await body() }; // mass assignment
    return json(200, vulnW.profiles[user.sub]);
  }
  const note = p.match(/^\/api\/notes\/(\d+)$/);
  if (note) {
    const n = vulnW.notes[note[1]];
    if (!n) return json(404, { error: 'not found' });
    if (req.method === 'PATCH' || req.method === 'PUT') { Object.assign(n, await body()); return json(200, n); } // no auth at all
    return json(200, n);
  }
  const msg = p.match(/^\/api\/messages\/(\d+)$/);
  if (msg) {
    const mm = vulnW.messages[msg[1]];
    if (!mm) return json(404, { error: 'not found' });
    if (req.method === 'DELETE') { if (!user) return json(401, { error: 'login' }); delete vulnW.messages[msg[1]]; return json(200, { deleted: true }); } // any user
    return json(200, mm);
  }
  if (p === '/api/orders' && req.method === 'POST') {
    if (!user) return json(401, { error: 'login' });
    const b = await body();
    const o = { id: 2000 + vulnW.orders.length, quantity: b.quantity, total: b.price ?? PRODUCT_PRICE * b.quantity }; // trusts the client
    vulnW.orders.push(o);
    return json(201, o);
  }
  if (p === '/assets/app.js') {
    res.writeHead(200, { ...base, 'Content-Type': 'application/javascript' });
    return res.end(`const OPENAI_KEY="${vulnKey}";fetch("/api/customers");fetch("/api/orders/1042");fetch("/api/me");fetch("/api/orders/1042/delete");\n//# sourceMappingURL=app.js.map`);
  }
  if (p === '/assets/app.js.map') return json(200, { version: 3, sources: ['src/App.jsx'], sourcesContent: ['const key = import.meta.env.VITE_OPENAI_API_KEY;'], mappings: '' });
  if (p === '/.env') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end(`OPENAI_API_KEY=${vulnKey}\n`); }
  if (p === '/api/customers') return json(200, customers);
  const m = p.match(/^\/api\/orders\/(\d+)$/);
  if (m) return orders[m[1]] ? json(200, orders[m[1]]) : json(404, { error: 'not found' });
  if (p === '/api/me') return user ? json(200, { ...(vulnW.profiles[user.sub] || { id: user.sub, email: user.email }), password_hash: '$2b$10$abcdefghijklmnopqrstuv' }) : json(401, { error: 'login' });
  if (p === '/api/login' && req.method === 'POST') {
    await readBody(req);
    const key = req.headers['x-forwarded-for'] || req.socket.remoteAddress; // the classic bug
    vulnServer.attempts = vulnServer.attempts || {};
    vulnServer.attempts[key] = (vulnServer.attempts[key] || 0) + 1;
    return vulnServer.attempts[key] > 5 ? json(429, { error: 'too many attempts' }) : json(401, { error: 'invalid' });
  }
  // SPA fallback for everything else
  res.writeHead(200, { ...base, 'Content-Type': 'text/html', 'Set-Cookie': 'session=abc123; Path=/' });
  const pageData = { props: { pageProps: { reviews: [{ text: 'Super!', author: { first_name: CANARY.first, last_name: CANARY.last, email: CANARY.email, password_hash: 'x' } }, { text: 'OK', author: customers[0] }] } } };
  res.end(`<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head><body><!-- TODO: admin password is in .env --><a href="/account">Konto</a><a href="/logout">Wyloguj</a><a href="/account/delete">Usuń konto</a><div id="root"></div><script id="__NEXT_DATA__" type="application/json">${JSON.stringify(pageData)}</script></body></html>`);
});

// Secure: same features, done right.
const secureJwtSecret = rand(64);
const secureW = writeData();
const secureServer = await listen(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const base = { 'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' };
  const json = (code, data) => { res.writeHead(code, { ...base, 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); };
  const bearer = (req.headers.authorization || '').replace(/^Bearer /, '');
  const viaCookie = !bearer && !!cookieOf(req, 'sid');
  const user = verifyJwt(bearer || cookieOf(req, 'sid'), secureJwtSecret);
  const p = url.pathname;
  // writes: JSON only, same-origin only for cookie sessions (CSRF), allowlisted fields, ownership, validation
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && p !== '/api/login') {
    if (!user) return json(401, { error: 'login' });
    if (!/^application\/json/.test(req.headers['content-type'] || '') && req.method !== 'DELETE') return json(415, { error: 'json only' });
    if (viaCookie && req.headers.origin && req.headers.origin !== `http://127.0.0.1:${secureServer.address().port}`) return json(403, { error: 'origin' });
    let b = {};
    try { b = JSON.parse(await readBody(req) || '{}'); } catch { return json(400, { error: 'bad json' }); }
    if (p === '/api/me' && req.method === 'PATCH') {
      const allowed = Object.fromEntries(Object.entries(b).filter(([k]) => ['bio', 'firstName'].includes(k)));
      secureW.profiles[user.sub] = { ...(secureW.profiles[user.sub] || { id: user.sub, firstName: 'Anna' }), ...allowed };
      return json(200, secureW.profiles[user.sub]);
    }
    const note = p.match(/^\/api\/notes\/(\d+)$/);
    if (note && (req.method === 'PATCH' || req.method === 'PUT')) {
      const n = secureW.notes[note[1]];
      if (!n || n.userId !== user.sub) return json(404, { error: 'not found' });
      n.text = String(b.text || n.text);
      return json(200, n);
    }
    const msg = p.match(/^\/api\/messages\/(\d+)$/);
    if (msg && req.method === 'DELETE') {
      const mm = secureW.messages[msg[1]];
      if (!mm || mm.userId !== user.sub) return json(404, { error: 'not found' });
      delete secureW.messages[msg[1]];
      return res.writeHead(204, base).end();
    }
    if (p === '/api/orders' && req.method === 'POST') {
      const q = b.quantity;
      if (!Number.isInteger(q) || q < 1 || q > 100) return json(400, { error: 'quantity' });
      const o = { id: 3000 + secureW.orders.length, quantity: q, total: PRODUCT_PRICE * q }; // price from the product table
      secureW.orders.push(o);
      return json(201, o);
    }
  }
  const sNote = p.match(/^\/api\/(notes|messages)\/(\d+)$/);
  if (sNote) {
    const rec = secureW[sNote[1]][sNote[2]];
    return user && rec && rec.userId === user.sub ? json(200, rec) : json(404, { error: 'not found' });
  }
  if (p === '/assets/app.js') { res.writeHead(200, { ...base, 'Content-Type': 'application/javascript' }); return res.end('fetch("/api/products");const o=(id)=>fetch("/api/orders/"+id);fetch("/api/me");'); }
  if (p === '/api/products') return json(200, [{ id: 1, name: 'Miód lipowy', price: 39 }, { id: 2, name: 'Miód gryczany', price: 42 }]);
  if (p === '/api/orders') return user ? json(200, Object.values(orders).filter((o) => o.userId === user.sub).map(({ id, item }) => ({ id, item }))) : json(401, { error: 'login' });
  const m = p.match(/^\/api\/orders\/(\d+)$/);
  if (m) {
    if (!user) return json(401, { error: 'login' });
    const o = orders[m[1]];
    return o && o.userId === user.sub ? json(200, { id: o.id, item: o.item }) : json(404, { error: 'not found' });
  }
  if (p === '/api/me') return user ? json(200, secureW.profiles[user.sub] || { id: user.sub, firstName: 'Anna' }) : json(401, { error: 'login' });
  if (p === '/api/invoices/77') return json(200, { error: 'forbidden' }); // 200 with an error body must not count as a leak
  if (p === '/api/login' && req.method === 'POST') {
    await readBody(req);
    const key = req.socket.remoteAddress; // proxy-aware IP, never the raw header
    secureServer.attempts = secureServer.attempts || {};
    secureServer.attempts[key] = (secureServer.attempts[key] || 0) + 1;
    return secureServer.attempts[key] > 5 ? json(429, { error: 'too many attempts' }) : json(401, { error: 'invalid' });
  }
  if (p.startsWith('/api/') || /\.[a-z0-9]+$/i.test(p) || p.startsWith('/.')) { res.writeHead(404, base); return res.end('not found'); }
  res.writeHead(200, { ...base, 'Content-Type': 'text/html', 'Set-Cookie': 'sid=r4nd0m; HttpOnly; SameSite=Lax; Path=/' });
  res.end('<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head><body><div id="root"></div></body></html>');
});

const exp = Math.floor(Date.now() / 1000) + 3600;
function probeConfig(port, jwtA, jwtB, cookieName) {
  return {
    base: `http://127.0.0.1:${port}`,
    pages: ['/', '/account'],
    canaries: [CANARY.last, CANARY.email, CANARY.phone, CANARY.note],
    users: { A: { bearer: jwtA, cookie: `${cookieName}=${jwtA}` }, B: { bearer: jwtB } },
    writeTests: {
      foreign: [
        { method: 'PATCH', path: '/api/notes/5', body: { text: '$MARKER' }, verify: '/api/notes/5' },
        { method: 'PUT', path: '/api/notes/5', body: { text: 'no marker here' } },
        { method: 'DELETE', path: '/api/messages/77', verify: '/api/messages/77' },
        { method: 'POST', path: '/api/payments/refund', body: { amount: 1 } },
      ],
      profile: { method: 'PATCH', path: '/api/me', body: { bio: '$MARKER' } },
      order: { method: 'POST', path: '/api/orders', body: { productId: 1, quantity: '$QUANTITY' } },
    },
    endpoints: [
      { method: 'GET', path: '/api/orders/1042', owner: 'B' },
      { method: 'GET', path: '/api/invoices/77', owner: 'B' },
      { method: 'GET', path: '/api/me', owner: 'A' },
      { method: 'GET', path: '/api/products', public: true },
    ],
    meEndpoint: '/api/me',
    login: { path: '/api/login', contentType: 'json', email: 'anna.a@example.test' },
  };
}

console.log('\nprobe.mjs – vulnerable server');
{
  const cfgFile = path.join(tmp, 'probe-vuln.json');
  fs.writeFileSync(cfgFile, JSON.stringify(probeConfig(vulnServer.address().port,
    signJwt({ sub: 1, email: 'anna.a@example.test', exp }, vulnJwtSecret), signJwt({ sub: 2, email: CANARY.email, exp }, vulnJwtSecret), 'session')));
  const r = await run('probe.mjs', ['--config', cfgFile, '--json', '--login-test']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('probe produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    const got = ids(report);
    check('exit code 2 (critical)', r.code === 2, `exit ${r.code}`);
    for (const id of ['exposed-openai-style-key', 'public-source-map', 'exposed-file', 'sensitive-in-page-data', 'canary-in-page', 'anon-canary',
      'anon-owned-resource', 'idor', 'jwt-weak-secret', 'jwt-none-accepted', 'cors-reflect', 'no-csp', 'no-frame-protection', 'cookie-flags',
      'x-powered-by', 'rate-limit-bypass', 'over-fetching', 'html-comment']) {
      check(`finds ${id}`, got.has(id), `got: ${[...got].join(', ')}`);
    }
    check('.git/HEAD on SPA fallback is not reported', !report.findings.some((f) => f.where === '/.git/HEAD'));
    check('never requested logout/delete URLs found in links or bundles', !vulnServer.unsafeHits, `${vulnServer.unsafeHits} hit(s)`);
    check('without --write-tests no write request was sent', !vulnServer.writes, `${vulnServer.writes} write(s)`);
    check('report never contains the full key', !r.out.includes(vulnKey));
  }
}

console.log('\nprobe.mjs – secure server');
{
  const cfgFile = path.join(tmp, 'probe-secure.json');
  fs.writeFileSync(cfgFile, JSON.stringify(probeConfig(secureServer.address().port,
    signJwt({ sub: 1, exp }, secureJwtSecret), signJwt({ sub: 2, exp }, secureJwtSecret), 'sid')));
  const r = await run('probe.mjs', ['--config', cfgFile, '--json', '--login-test']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('probe produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    check('no critical/high/medium findings', report.counts.critical + report.counts.high + report.counts.medium === 0, report.findings.map((f) => `${f.severity} ${f.id} ${f.where}`).join('; '));
    check('exit code 0', r.code === 0, `exit ${r.code}`);
    check('login test ran and was not bypassed', /bypass 0\/5/.test(report.coverage.loginTest), report.coverage.loginTest);
    check('discovered /api/orders from the bundle', report.coverage.discoveredEndpoints.includes('/api/orders'), report.coverage.discoveredEndpoints.join(', '));
  }
}

console.log('\nprobe.mjs – safety');
{
  const r = await run('probe.mjs', ['--base', 'https://example.com']);
  check('refuses a non-local host without --confirm-owner', r.code === 3 && /confirm-owner/.test(r.err), `exit ${r.code} ${r.err}`);
  const stagingCfg = path.join(tmp, 'probe-staging.json');
  fs.writeFileSync(stagingCfg, JSON.stringify({ base: 'https://shop.example.com', writeTests: { order: { path: '/api/orders' } } }));
  const r2 = await run('probe.mjs', ['--config', stagingCfg, '--confirm-owner', '--write-tests']);
  check('write tests on a non-local host need --confirm-staging too', r2.code === 3 && /confirm-staging/.test(r2.err), `exit ${r2.code} ${r2.err}`);
  const r3 = await run('probe.mjs', ['--base', `http://127.0.0.1:${vulnServer.address().port}`, '--write-tests']);
  check('--write-tests without a writeTests config is refused', r3.code === 3 && /writeTests/.test(r3.err), `exit ${r3.code} ${r3.err}`);
}

console.log('\nprobe.mjs --write-tests – vulnerable server');
{
  vulnServer.writes = 0;
  const r = await run('probe.mjs', ['--config', path.join(tmp, 'probe-vuln.json'), '--json', '--write-tests']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('probe produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    const got = ids(report);
    for (const id of ['anon-write', 'anon-write-suspected', 'cross-user-delete', 'mass-assignment-role', 'csrf', 'quantity-not-validated', 'quantity-no-maximum', 'client-price-trusted']) {
      check(`finds ${id}`, got.has(id), `got: ${[...got].join(', ')}`);
    }
    const reqs = report.coverage.writeTests.requests;
    check('payment-like path was skipped, not sent', !reqs.some((x) => /payments/.test(x)) && report.coverage.writeTests.notes.some((n) => /payment/.test(n)), reqs.join('; '));
    check('B\'s message was really deleted by A (the proof)', !vulnW.messages[77]);
    check('writes stayed under the cap', vulnServer.writes > 0 && vulnServer.writes <= 40, `${vulnServer.writes}`);
  }
}

console.log('\nprobe.mjs --write-tests – secure server');
{
  const r = await run('probe.mjs', ['--config', path.join(tmp, 'probe-secure.json'), '--json', '--write-tests']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('probe produced JSON', !!report, r.err.slice(0, 300));
  if (report) {
    check('no critical/high/medium findings', report.counts.critical + report.counts.high + report.counts.medium === 0, report.findings.map((f) => `${f.severity} ${f.id} ${f.where}`).join('; '));
    check('write requests were really sent', report.coverage.writeTests.requests.length >= 10, report.coverage.writeTests.requests.join('; '));
    check('B\'s records are untouched', secureW.messages[77] && secureW.notes[5].text === 'B private note');
    check('A did not become admin', !JSON.stringify(secureW.profiles).includes('admin'), JSON.stringify(secureW.profiles));
    check('price test reported as "check by hand", not as a finding', report.coverage.writeTests.notes.some((n) => /price test/.test(n)), report.coverage.writeTests.notes.join(' | '));
  }
}
vulnServer.close();
secureServer.close();

// ---------- 4. secret guard hook ----------

console.log('\nsecret-guard.mjs');
async function guard(tool, toolInput, cwd = tmp, env = {}) {
  const r = await run('secret-guard.mjs', [], { input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: toolInput, cwd, session_id: 't', tool_use_id: 'u' }), env });
  let decision = 'allow';
  let reason = '';
  if (r.out.trim()) {
    try { const o = JSON.parse(r.out); decision = o.hookSpecificOutput?.permissionDecision || 'allow'; reason = o.hookSpecificOutput?.permissionDecisionReason || ''; } catch { decision = 'bad-json'; }
  }
  return { decision, reason, code: r.code };
}
const W = (file, content) => ['Write', { file_path: path.join(tmp, 'g', file), content }];
const cases = [
  ['deny: OpenAI key in a React component', W('src/App.jsx', `const key = "${fake.openai()}";`), 'deny'],
  ['deny: VITE_ secret in .env', W('.env', `VITE_OPENAI_API_KEY=${fake.openai()}`), 'deny'],
  ['deny: VITE_ secret in .env (Windows path)', ['Write', { file_path: ['C:', 'proj', '.env.local'].join('\\'), content: `NEXT_PUBLIC_STRIPE_SECRET_KEY=${fake.stripe()}` }], 'deny'],
  ['allow: server secret in .env', W('.env', `OPENAI_API_KEY=${fake.openai()}\nJWT_SECRET=${rand(48)}`), 'allow'],
  ['allow: Supabase anon key with public prefix', W('.env', `VITE_SUPABASE_ANON_KEY=${supaJwt('anon')}`), 'allow'],
  ['deny: real-looking key in .env.example', W('.env.example', `STRIPE_SECRET_KEY=${fake.stripe()}`), 'deny'],
  ['allow: placeholder in .env.example', W('.env.example', `OPENAI_API_KEY=${['sk', 'your-key-here'].join('-')}`), 'allow'],
  ['deny: AWS key in README', W('README.md', `aws key: ${fake.aws()}`), 'deny'],
  ['deny: express-session keyboard cat', W('server/app.js', "app.use(session({ secret: 'keyboard cat', resave: false }));"), 'deny'],
  ['deny: JWT secret fallback literal', W('server/auth.ts', "const secret = process.env.JWT_SECRET || 'changeme';"), 'deny'],
  ['deny: jwt.sign with literal', W('server/auth.js', "const t = jwt.sign({ id }, 'mySecretValue123');"), 'deny'],
  ['allow: JWT secret from env with startup check', W('server/auth.js', "const secret = process.env.JWT_SECRET;\nif (!secret) throw new Error('JWT_SECRET missing');"), 'allow'],
  ['deny: Edit adds import.meta.env.VITE_STRIPE_SECRET_KEY', ['Edit', { file_path: path.join(tmp, 'g', 'src', 'pay.ts'), old_string: 'x', new_string: 'const k = import.meta.env.VITE_STRIPE_SECRET_KEY;' }], 'deny'],
  ['allow: ordinary component', W('src/Button.tsx', 'export const Button = () => <button className="sk-skeleton-loader-wrapper">Kup</button>;'), 'allow'],
  ['deny: literal key in a curl command', ['Bash', { command: `curl -H "Authorization: Bearer ${fake.openai()}" https://api.openai.com/v1/models` }], 'deny'],
  ['allow: env var in a curl command', ['Bash', { command: 'curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models' }], 'allow'],
  ['deny: PowerShell with a literal GitHub token', ['PowerShell', { command: `$env:GH_TOKEN = "${fake.github()}"; gh repo list` }], 'deny'],
  ['allow: harmless command', ['Bash', { command: 'npm run build && ls dist' }], 'allow'],
  ['deny: VITE_GEMINI_KEY in .env (no "API" in the name)', W('.env', `VITE_GEMINI_KEY=${rand(39)}`), 'deny'],
  ['allow: Firebase config reading VITE_API_KEY', W('src/firebase.ts', "export const app = initializeApp({ apiKey: import.meta.env.VITE_API_KEY, authDomain: 'shop.firebaseapp.com' });"), 'allow'],
  ['deny: .env.example teaching VITE_OPENAI_API_KEY', W('.env.example', `VITE_OPENAI_API_KEY=${['sk', 'your-key-here'].join('-')}`), 'deny'],
  ['deny: JWT_SECRET=changeme in .env.example', W('.env.example', 'JWT_SECRET=changeme'), 'deny'],
  ['allow: empty JWT_SECRET in .env.example', W('.env.example', '# generate: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'base64url\'))"\nJWT_SECRET='), 'allow'],
];
for (const [name, [tool, input], expected] of cases) {
  const r = await guard(tool, input);
  check(name, r.decision === expected, `got ${r.decision} ${r.reason.slice(0, 160)}`);
}

// git scenarios
const repo = path.join(tmp, 'gitrepo');
fs.mkdirSync(repo, { recursive: true });
gitInit(repo);
fs.writeFileSync(path.join(repo, 'index.js'), 'console.log("hi");\n');
fs.writeFileSync(path.join(repo, '.env'), `OPENAI_API_KEY=${fake.openai()}\n`);
{
  const r = await guard('Bash', { command: 'git add . && git commit -m "init"' }, repo);
  check('deny: git add . && commit with un-ignored .env', r.decision === 'deny' && /\.env/.test(r.reason), `${r.decision} ${r.reason.slice(0, 160)}`);
}
{
  const r = await guard('Bash', { command: 'git add -f .env' }, repo);
  check('deny: git add -f .env', r.decision === 'deny', `${r.decision} ${r.reason.slice(0, 160)}`);
}
git(repo, 'add', '-f', '.env');
{
  const r = await guard('Bash', { command: 'git commit -m "add config"' }, repo);
  check('deny: commit with staged .env', r.decision === 'deny', `${r.decision} ${r.reason.slice(0, 160)}`);
}
git(repo, 'rm', '-q', '--cached', '.env');
fs.writeFileSync(path.join(repo, '.gitignore'), '.env\n');
fs.writeFileSync(path.join(repo, 'config.js'), `module.exports = { aws: "${fake.aws()}" };\n`);
git(repo, 'add', 'config.js');
{
  const r = await guard('Bash', { command: 'git commit -m "config"' }, repo);
  check('deny: commit with a staged AWS key', r.decision === 'deny' && /AWS/.test(r.reason), `${r.decision} ${r.reason.slice(0, 160)}`);
}
git(repo, 'rm', '-q', '--cached', 'config.js');
fs.rmSync(path.join(repo, 'config.js'));
git(repo, 'add', '.gitignore', 'index.js');
{
  const r = await guard('PowerShell', { command: 'git add .; git commit -m "clean"' }, repo);
  check('allow: clean commit with .env ignored', r.decision === 'allow', `${r.decision} ${r.reason.slice(0, 160)}`);
}

// npm publish
let hasNpm = true;
try {
  if (process.platform === 'win32') execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm --version'], { stdio: 'ignore' });
  else execFileSync('npm', ['--version'], { stdio: 'ignore' });
} catch { hasNpm = false; }
if (hasNpm) {
  const pkgDir = path.join(tmp, 'pkg');
  writeTree(pkgDir, { 'package.json': JSON.stringify({ name: 'leakguard-test-pkg', version: '0.0.1' }), 'index.js': 'module.exports = 1;\n', '.env': `OPENAI_API_KEY=${fake.openai()}\n` });
  const r = await guard('Bash', { command: 'npm publish' }, pkgDir);
  check('deny: npm publish that would include .env', r.decision === 'deny' && /\.env/.test(r.reason), `${r.decision} ${r.reason.slice(0, 160)}`);
  fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({ name: 'leakguard-test-pkg', version: '0.0.1', files: ['index.js'] }));
  const r2 = await guard('Bash', { command: 'npm publish' }, pkgDir);
  check('allow: npm publish with a "files" allowlist', r2.decision === 'allow', `${r2.decision} ${r2.reason.slice(0, 160)}`);
} else {
  console.log('  skip npm publish checks (npm not found)');
}

{
  const r = await run('secret-guard.mjs', [], { input: 'not json' });
  check('fails open on invalid input', r.code === 0 && !r.out.trim());
  const off = await guard(...W('src/App.jsx', `const key = "${fake.openai()}";`), tmp, { LEAKGUARD_GUARD: 'off' });
  check('LEAKGUARD_GUARD=off disables the guard', off.decision === 'allow');
}

// ---------- 5. Stop gate ----------

console.log('\nscan-gate.mjs');
const hookJson = (r) => { try { return r.out.trim() ? JSON.parse(r.out) : null; } catch { return { bad: r.out }; } };
const stop = async (sid, active = false, env = {}) => hookJson(await run('scan-gate.mjs', [], { input: JSON.stringify({ session_id: sid, hook_event_name: 'Stop', stop_hook_active: active, cwd: tmp }), env }));
const preTool = (sid, tool, toolInput, cwd) => run('secret-guard.mjs', [], { input: JSON.stringify({ session_id: sid, hook_event_name: 'PreToolUse', tool_name: tool, tool_input: toolInput, cwd }) });
const ALG_NONE = "const user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256', 'none'] });\n";
const ALG_OK = "const user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });\n";
{
  const proj = path.join(tmp, 'gate1');
  writeTree(proj, { 'package.json': JSON.stringify({ name: 'g1', dependencies: { express: '^5.0.0' } }), '.gitignore': '.env\n' });
  const file = path.join(proj, 'server', 'auth.js');
  await preTool('g1', 'Write', { file_path: file, content: ALG_NONE }, proj);
  writeTree(proj, { 'server/auth.js': ALG_NONE });
  const s1 = await stop('g1');
  check('blocks the stop when a changed file has a CRITICAL finding', s1?.decision === 'block' && /alg "none"/.test(s1.reason) && /auth\.js/.test(s1.reason), JSON.stringify(s1)?.slice(0, 200));
  const s2 = await stop('g1', true);
  check('blocks a second time while it is not fixed', s2?.decision === 'block' && /attempt 2 of 2/.test(s2.reason), JSON.stringify(s2)?.slice(0, 200));
  const s3 = await stop('g1', true);
  check('then lets Claude stop and warns the user (no endless loop)', !s3?.decision && /still open/.test(s3?.systemMessage || ''), JSON.stringify(s3)?.slice(0, 200));
  await preTool('g1', 'Edit', { file_path: file, old_string: "'HS256', 'none'", new_string: "'HS256'" }, proj);
  writeTree(proj, { 'server/auth.js': ALG_OK });
  check('fixed file: no block', !(await stop('g1'))?.decision);
  await preTool('g1', 'Write', { file_path: file, content: ALG_NONE }, proj);
  writeTree(proj, { 'server/auth.js': ALG_NONE });
  const s5 = await stop('g1');
  check('a new problem after the warning blocks again', s5?.decision === 'block');
  writeTree(proj, { 'server/auth.js': ALG_OK });
  check('fixed without a new edit event: the pending finding is rechecked and cleared', !(await stop('g1', true))?.decision);
}
{
  const proj = path.join(tmp, 'gate2');
  writeTree(proj, { 'package.json': JSON.stringify({ name: 'g2', dependencies: { express: '^5.0.0' } }), 'server/old.js': ALG_NONE, 'src/ok.js': 'export const ok = 1;\n' });
  await preTool('g2', 'Edit', { file_path: path.join(proj, 'src', 'ok.js'), old_string: '1', new_string: '2' }, proj);
  check('old problem in a file not changed this session: no block', !(await stop('g2'))?.decision);
  check('session without changes: no output at all', (await stop('g-empty')) === null);
}
{
  const proj = path.join(tmp, 'gate3');
  writeTree(proj, { 'package.json': JSON.stringify({ name: 'g3', dependencies: { express: '^5.0.0' } }), 'server/old.js': ALG_NONE });
  const past = new Date(Date.now() - 3600 * 1000);
  fs.utimesSync(path.join(proj, 'server', 'old.js'), past, past);
  await preTool('g3', 'Bash', { command: "sed -i 's/a/b/' server/new.js" }, proj);
  writeTree(proj, { 'server/new.js': ALG_NONE });
  const s = await stop('g3');
  check('file written by a shell command is scanned too', s?.decision === 'block' && /new\.js/.test(s.reason), JSON.stringify(s)?.slice(0, 200));
  check('…but the old untouched file is not blamed', s?.decision === 'block' && !/old\.js/.test(s.reason));
  const touches = path.join(tmp, 'state', 'g3', 'touches');
  const count = () => (fs.existsSync(touches) ? fs.readdirSync(touches).length : 0);
  const before = count();
  await preTool('g3', 'Bash', { command: 'git status && git log --oneline' }, proj);
  const afterRead = count();
  await preTool('g3', 'PowerShell', { command: 'Set-Content server/x.js "1"' }, proj);
  check('read-only shell commands are not logged, writing ones are', before === 0 && afterRead === 0 && count() === 1, `${before}/${afterRead}/${count()}`);
}
{
  const loose = path.join(tmp, 'loose');
  const file = path.join(loose, 'server.js');
  await preTool('g4', 'Write', { file_path: file, content: ALG_NONE }, loose);
  writeTree(loose, { 'server.js': ALG_NONE });
  const s = await stop('g4');
  check('a loose file outside any project is scanned on its own', s?.decision === 'block', JSON.stringify(s)?.slice(0, 200));
  await preTool('g5', 'Write', { file_path: file, content: ALG_NONE }, loose);
  check('LEAKGUARD_GATE=off disables the gate', (await stop('g5', false, { LEAKGUARD_GATE: 'off' })) === null);
  const bad = await run('scan-gate.mjs', [], { input: 'not json' });
  check('gate fails open on invalid input', bad.code === 0 && !bad.out.trim());
}

// ---------- 6. browser check ----------

console.log('\nbrowser-check.mjs – HAR');
const harEntry = (url, mime, text, extra = {}) => ({
  request: { method: 'GET', url, headers: [] },
  response: { status: extra.status || 200, headers: [], cookies: extra.cookies || [], content: { mimeType: mime, text } },
  _resourceType: extra.type || 'fetch', ...(extra.ws ? { _webSocketMessages: extra.ws } : {}),
});
const leakyJwt = signJwt({ sub: 1, exp }, rand(30));
const vulnHar = { log: { entries: [
  harEntry('http://shop.test/account', 'text/html', '<html><body>Konto</body></html>', { type: 'document', cookies: [{ name: 'session', value: 'abc', httpOnly: false, secure: false }] }),
  harEntry('http://shop.test/api/orders', 'application/json', JSON.stringify([{ id: 1, item: 'Miód' }, { id: 2, note: CANARY.note, customer: { last_name: CANARY.last } }])),
  harEntry('http://shop.test/api/me', 'application/json', JSON.stringify({ id: 1, firstName: 'Anna', password_hash: '$2b$10$abcdefghijklmnopqrstuv' })),
  harEntry('http://shop.test/api/report', 'application/json', JSON.stringify({ error: 'boom', stack: 'Error: boom\n    at Object.<anonymous> (/srv/app/server.js:10:5)' }), { status: 500 }),
  harEntry(`https://analytics.example/collect?uid=1&token=${leakyJwt}`, 'image/gif', '', { type: 'image' }),
  harEntry('ws://shop.test/live', 'application/json', '', { type: 'websocket', ws: [{ type: 'receive', data: JSON.stringify({ event: 'order', email: CANARY.email }) }] }),
] } };
const secureHar = { log: { entries: [
  harEntry('http://shop.test/account', 'text/html', '<html><body>Konto</body></html>', { type: 'document', cookies: [{ name: 'sid', value: 'abc', httpOnly: true, secure: false, sameSite: 'Lax' }] }),
  harEntry('http://shop.test/api/orders', 'application/json', JSON.stringify([{ id: 1, item: 'Miód' }])),
  harEntry('http://shop.test/api/me', 'application/json', JSON.stringify({ id: 1, firstName: 'Anna' })),
  harEntry('http://shop.test/api/report', 'application/json', JSON.stringify({ error: 'Something went wrong', id: 'e-42' }), { status: 500 }),
  harEntry('https://analytics.example/collect?uid=1&page=%2Faccount', 'image/gif', '', { type: 'image' }),
] } };
const harCfg = path.join(tmp, 'har-cfg.json');
fs.writeFileSync(harCfg, JSON.stringify({ canaries: [CANARY.last, CANARY.email, CANARY.note] }));
{
  fs.writeFileSync(path.join(tmp, 'vuln.har'), JSON.stringify(vulnHar));
  const r = await run('browser-check.mjs', ['--har', path.join(tmp, 'vuln.har'), '--config', harCfg, '--json']);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* see check */ }
  check('HAR report produced', !!report, r.err.slice(0, 300));
  if (report) {
    const got = ids(report);
    check('exit code 2 (critical)', r.code === 2, `exit ${r.code}`);
    for (const id of ['browser-canary', 'browser-over-fetching', 'verbose-error', 'token-to-third-party', 'browser-cookie-flags']) check(`finds ${id}`, got.has(id), `got: ${[...got].join(', ')}`);
    check('canary in a websocket frame is found', report.findings.some((f) => f.id === 'browser-canary' && /websocket/.test(f.where)));
    check('report never contains the full token', !r.out.includes(leakyJwt));
  }
  fs.writeFileSync(path.join(tmp, 'secure.har'), JSON.stringify(secureHar));
  const s = await run('browser-check.mjs', ['--har', path.join(tmp, 'secure.har'), '--config', harCfg, '--json']);
  let sr = null;
  try { sr = JSON.parse(s.out); } catch { /* see check */ }
  check('secure HAR: no critical/high/medium findings, exit 0', !!sr && s.code === 0 && sr.counts.critical + sr.counts.high + sr.counts.medium === 0, sr ? sr.findings.map((f) => `${f.severity} ${f.id}`).join('; ') : s.err.slice(0, 200));
  const bad = await run('browser-check.mjs', ['--har', path.join(tmp, 'missing.har')]);
  check('missing HAR file: exit 3', bad.code === 3);
  const far = await run('browser-check.mjs', ['--base', 'https://example.com']);
  check('live mode refuses a non-local host without --confirm-owner', far.code === 3 && /confirm-owner/.test(far.err), far.err);
  // a "browser" that exits at once (node itself): retried once, then a clear error, without waiting for the timeouts
  const t0 = Date.now();
  const dead = await run('browser-check.mjs', ['--base', 'http://127.0.0.1:9', '--browser', process.execPath]);
  check('a browser that dies at start: retried, clear error, exit 3, no long wait', dead.code === 3 && /browser exited.*after 2 attempts/.test(dead.err) && Date.now() - t0 < 20000, `${dead.code} ${dead.err.slice(0, 200)} ${Date.now() - t0} ms`);
}

console.log('\nbrowser-check.mjs – live (headless Chrome/Edge)');
function browserSite(vulnerable) {
  const state = { loginBody: null, logoutHits: 0 };
  const srvP = listen(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const html = (s, headers = {}) => { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...headers }); res.end(s); };
    const json = (code, d) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(d)); };
    const logged = cookieOf(req, vulnerable ? 'session' : 'sid') === 'ok-session-value-123';
    if (u.pathname === '/logout') { state.logoutHits++; return html('bye'); }
    if (u.pathname === '/login' && req.method === 'POST') {
      state.loginBody = await readBody(req);
      res.writeHead(302, { Location: '/account', 'Set-Cookie': vulnerable ? 'session=ok-session-value-123; Path=/' : 'sid=ok-session-value-123; HttpOnly; SameSite=Lax; Path=/' });
      return res.end();
    }
    if (u.pathname === '/login') return html('<form method="post" action="/login"><input name="email"><input name="password" type="password"><button type="submit">Zaloguj</button></form>');
    if (u.pathname === '/api/customers') return logged ? json(200, vulnerable ? customers.map((c) => ({ ...c, password_hash: '$2b$10$abcdefghijklmnopqrstuv' })) : [{ id: 1, first_name: 'Anna' }]) : json(401, { error: 'login' });
    if (u.pathname === '/api/report') return vulnerable ? json(500, { error: 'SequelizeDatabaseError: relation "orderz" does not exist' }) : json(500, { error: 'Something went wrong' });
    const port = srv.address().port;
    const script = vulnerable
      ? `localStorage.setItem('token', ${JSON.stringify(leakyJwt)}); fetch('/api/customers'); fetch('/api/report');
         new Image().src = 'http://localhost:${port}/pixel?token=' + localStorage.getItem('token');`
      : "fetch('/api/customers'); fetch('/api/report');";
    return html(`<!doctype html><a href="/account">Konto</a> <a href="/logout">Wyloguj</a><script>${script}</script>`);
  });
  let srv;
  return srvP.then((s) => { srv = s; return { srv: s, state }; });
}
{
  const cfgFor = (port) => ({ base: `http://127.0.0.1:${port}`, canaries: [CANARY.last, CANARY.email], browser: { login: { path: '/login', fields: { 'input[name=email]': 'anna.a@example.test', 'input[name=password]': 'test-only-password' }, submit: 'button[type=submit]' } } });
  const v = await browserSite(true);
  const vCfg = path.join(tmp, 'browser-vuln.json');
  fs.writeFileSync(vCfg, JSON.stringify(cfgFor(v.srv.address().port)));
  const r = await run('browser-check.mjs', ['--config', vCfg, '--json']);
  if (r.code === 3 && /No Chrome/.test(r.err)) {
    console.log('  skip live browser checks (no Chrome/Edge/Chromium installed)');
  } else {
    let report = null;
    try { report = JSON.parse(r.out); } catch { /* see check */ }
    check('live report produced', !!report, (r.err || r.out).slice(0, 400));
    if (report) {
      const got = ids(report);
      for (const id of ['browser-canary', 'browser-over-fetching', 'verbose-error', 'token-in-web-storage', 'token-to-third-party', 'browser-cookie-flags']) check(`finds ${id}`, got.has(id), `got: ${[...got].join(', ')}`);
      check('logged in through the form from the config', /anna\.a%40example\.test/.test(v.state.loginBody || '') && /\/account/.test(report.coverage.login || ''), `${v.state.loginBody} | ${report.coverage.login}`);
      check('never opened the /logout link', v.state.logoutHits === 0, `${v.state.logoutHits} hit(s)`);
    }
    const s = await browserSite(false);
    const sCfg = path.join(tmp, 'browser-secure.json');
    fs.writeFileSync(sCfg, JSON.stringify(cfgFor(s.srv.address().port)));
    const sr = await run('browser-check.mjs', ['--config', sCfg, '--json']);
    let srep = null;
    try { srep = JSON.parse(sr.out); } catch { /* see check */ }
    check('secure site: no critical/high/medium findings, exit 0', !!srep && sr.code === 0 && srep.counts.critical + srep.counts.high + srep.counts.medium === 0,
      srep ? srep.findings.map((f) => `${f.severity} ${f.id} ${f.where}`).join('; ') : (sr.err || sr.out).slice(0, 300));
    check('secure site: the logged-in API was really checked', !!srep && srep.coverage.bodies >= 2 && /\/account/.test(srep.coverage.login || ''), srep ? `${srep.coverage.bodies} bodies, ${srep.coverage.login}` : '');
    s.srv.close();
  }
  v.srv.close();
}

// ---------- 7. leakguard CLI, summary, fix prompt, export-rules, installer, manifests ----------

const repoRoot = path.join(here, '..');
function runFile(file, args, { env, cwd } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [file, ...args], { cwd, env: { ...process.env, ...TEST_ENV, NO_COLOR: '1', ...env } });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('close', (code) => resolve({ code, out, err }));
    child.stdin.end();
  });
}
const cli = (args, opts) => runFile(path.join(repoRoot, 'cli', 'leakguard.mjs'), args, opts);

console.log('\nscan.mjs – summary box and --fix-prompt');
{
  const r = await run('scan.mjs', [vuln, '--fix-prompt']);
  const box = r.out.split('\n').filter((l) => /^[│╭├╰]/.test(l));
  check('FAIL summary box at the end', r.code === 2 && box.length >= 6 && box.some((l) => /FAIL\s+critical \d+ · high \d+/.test(l)), box.join('\n'));
  check('the box names the folder, not the full path', box.some((l) => l.includes('leakguard scan · vulnerable')) && !box.some((l) => l.includes(tmp)));
  check('all box lines have the same width', new Set(box.map((l) => [...l].length)).size === 1, box.map((l) => [...l].length).join(','));
  check('--fix-prompt prints a copyable fix list', /leakguard fix prompt/.test(r.out) && /Findings:\n1\. \[CRITICAL\]/.test(r.out) && /npx github:LUTEKal\/leakguard scan/.test(r.out));
  check('fix prompt and box never contain the full key', !r.out.includes(vulnKey));
  const j = await run('scan.mjs', [vuln, '--json', '--fix-prompt']);
  let rep = null;
  try { rep = JSON.parse(j.out); } catch { /* see check */ }
  check('--json --fix-prompt adds fixPrompt and status', !!rep && rep.status === 'FAIL' && /Findings:/.test(rep.fixPrompt || '') && !j.out.includes(vulnKey));
  const s = await run('scan.mjs', [secure, '--no-git']);
  check('secure project: PASS box, exit 0', s.code === 0 && /│ PASS\s+critical 0 · high 0/.test(s.out), s.out.slice(-600));
  const bad = await run('scan.mjs', [vuln, '--out']);
  check('--out without a value is an error, not a crash', bad.code === 3 && /needs a value/.test(bad.err), `${bad.code} ${bad.err.slice(0, 200)}`);
}

console.log('\nmasking');
{
  const k = fake.openai();
  const jwt = supaJwt('service_role');
  const red = P.redact(`createClient(url, "${jwt}"); const k = "${k}"; // owner: anna.kowalska@firma.pl tok=${rand(40)}`);
  check('redact() masks keys, JWTs, long tokens and emails', !red.includes(k) && !red.includes(jwt) && !red.includes('anna.kowalska@firma.pl') && !/[A-Za-z0-9]{40}/.test(red), red);
  check('redact() leaves ordinary code alone', P.redact('import Card from "../components/ProductCardWithVeryLongName"').includes('ProductCardWithVeryLongName'));
  const m = path.join(tmp, 'masking');
  writeTree(m, {
    'package.json': JSON.stringify({ name: 'm', private: true, devDependencies: { vite: '^7.0.0' } }),
    'src/login.js': 'export const demo = { email: "admin@real-shop.example.com", password: "admin123" };\n',
    'src/admin.js': `const sb = createClient(url, "${jwt}"); // service_role for the admin page\n`,
  });
  const r = await run('scan.mjs', [m, '--json', '--no-git']);
  let rep = null;
  try { rep = JSON.parse(r.out); } catch { /* see check */ }
  const ev = (id) => rep?.findings.find((f) => f.id === id)?.evidence || '';
  check('demo-account email is masked in the evidence', !!ev('credentials-in-client') && !ev('credentials-in-client').includes('admin@real-shop'), ev('credentials-in-client'));
  check('the service_role key is masked in the code snippet', !!rep && !r.out.includes(jwt), ev('service-role-in-client'));
  check('.har files count as sensitive', /HAR/.test(P.sensitiveFileReason('exports/session.har') || '') && !P.sensitiveFileReason('har.js'));
  fs.writeFileSync(path.join(repo, 'session.har'), JSON.stringify({ log: { entries: [] } }));
  const g = await guard('Bash', { command: 'git add -f session.har' }, repo);
  check('deny: git add -f session.har', g.decision === 'deny' && /HAR/.test(g.reason), `${g.decision} ${g.reason.slice(0, 160)}`);
  fs.rmSync(path.join(repo, 'session.har'));
}

console.log('\nleakguard CLI');
{
  const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
  check('package.json: bin leakguard, Node >= 20, no dependencies', pkg.bin?.leakguard === './cli/leakguard.mjs' && pkg.engines?.node === '>=20' && !pkg.dependencies && !pkg.devDependencies);
  check('package.json "files" ships the CLI and the skill', ['cli/', 'skills/', 'install.mjs'].every((f) => pkg.files.includes(f)));
  const v = await cli(['--version']);
  check('leakguard --version', v.code === 0 && v.out.trim() === pkg.version, v.out + v.err);
  const h = await cli([]);
  check('leakguard without a command shows help', h.code === 0 && /leakguard scan/.test(h.out) && /export-rules/.test(h.out));
  const s = await cli(['scan', secure, '--no-git']);
  check('leakguard scan <dir> passes on the secure project', s.code === 0 && /PASS/.test(s.out), s.out.slice(-300) + s.err);
  const sv = await cli(['scan', vuln]);
  check('leakguard scan keeps the exit code (2 = critical)', sv.code === 2);
  const here2 = await cli(['scan', '--no-git'], { cwd: secure });
  check('leakguard scan defaults to the current folder', here2.code === 0 && here2.out.includes('leakguard scan · secure'), here2.out.slice(-300));
  const u = await cli(['nope']);
  check('unknown command: exit 1', u.code === 1 && /unknown command/.test(u.err));
}

console.log('\nexport-rules');
{
  const d = path.join(tmp, 'rules');
  writeTree(d, { 'AGENTS.md': '# Team rules\n\nUse pnpm.\n' });
  const a = await cli(['export-rules', '--all', '--dir', d]);
  const agents = () => fs.readFileSync(path.join(d, 'AGENTS.md'), 'utf8');
  const mdc = path.join(d, '.cursor', 'rules', 'leakguard.mdc');
  check('writes Cursor, Codex and Windsurf files', a.code === 0 && fs.existsSync(mdc) && fs.existsSync(path.join(d, '.windsurfrules')) && /leakguard:start/.test(agents()), a.out + a.err);
  check('keeps the rest of AGENTS.md', agents().startsWith('# Team rules\n\nUse pnpm.\n'));
  check('Cursor rule is always applied', /^---\ndescription: .+\nglobs:\nalwaysApply: true\n---/.test(fs.readFileSync(mdc, 'utf8')));
  check('rules come from SKILL.md', /No secret in anything the browser downloads/.test(agents()) && /server checks access on every request/.test(agents()));
  const before = agents();
  const b = await cli(['export-rules', '--codex', '--dir', d]);
  check('running it again changes nothing (one section)', b.code === 0 && agents() === before && agents().split('leakguard:start').length === 2, b.out);
  fs.writeFileSync(path.join(d, 'AGENTS.md'), before.replace('No secret in anything', 'OLD TEXT'));
  await cli(['export-rules', '--codex', '--dir', d]);
  check('an outdated section is replaced', agents() === before);
  const so = await cli(['export-rules', '--stdout']);
  check('--stdout prints the rules', so.code === 0 && /leakguard:start/.test(so.out) && /leakguard:end/.test(so.out));
  const none = await cli(['export-rules']);
  const dirMissing = await cli(['export-rules', '--all', '--dir']);
  check('missing target or --dir value: exit 1', none.code === 1 && dirMissing.code === 1);
}

console.log('\ninstall.mjs');
{
  const inst = path.join(repoRoot, 'install.mjs');
  const t1 = await runFile(inst, ['--target']);
  const t2 = await runFile(inst, ['--settings', '--dry-run']);
  check('--target without a value: clear error, exit 1', t1.code === 1 && /--target needs a value/.test(t1.err), t1.err);
  check('--settings followed by another option: exit 1', t2.code === 1 && /--settings needs a value/.test(t2.err), t2.err);
  const base = path.join(tmp, 'inst');
  const skills = path.join(base, 'skills');
  const settingsFile = path.join(base, 'settings.json');
  const legacy = (n) => path.join(skills, 'f12-proof', 'scripts', n).split(path.sep).join('/');
  writeTree(base, {
    'skills/f12-proof/SKILL.md': '---\nname: f12-proof\ndescription: old\n---\n',
    'skills/other/SKILL.md': '---\nname: other\n---\n',
    'settings.json': JSON.stringify({ hooks: {
      PreToolUse: [
        { matcher: 'Bash', hooks: [{ type: 'command', command: 'echo keep-me' }] },
        { matcher: 'Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell', hooks: [{ type: 'command', command: 'node', args: [legacy('secret-guard.mjs')] }] },
      ],
      Stop: [{ hooks: [{ type: 'command', command: `node "${legacy('scan-gate.mjs')}"` }] }],
    } }, null, 2),
  });
  const r = await runFile(inst, ['--target', skills, '--settings', settingsFile]);
  const st = () => JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  const all = (s) => JSON.stringify(s.hooks || {});
  check('install: skill copied, old f12-proof folder removed, others kept', r.code === 0 && fs.existsSync(path.join(skills, 'leakguard', 'SKILL.md')) && !fs.existsSync(path.join(skills, 'f12-proof')) && fs.existsSync(path.join(skills, 'other')), r.out + r.err);
  check('install: old f12-proof hooks replaced by leakguard hooks', !/f12-proof/.test(all(st())) && /leakguard\/scripts\/secret-guard\.mjs/.test(all(st())) && /leakguard\/scripts\/scan-gate\.mjs/.test(all(st())), all(st()));
  check('install: unrelated hooks are kept', /keep-me/.test(all(st())));
  await runFile(inst, ['--target', skills, '--settings', settingsFile, '--with-hook']);
  const count = (s, ev, name) => (s.hooks?.[ev] || []).flatMap((g) => g.hooks).filter((h) => JSON.stringify(h).includes(name)).length;
  check('--with-hook twice: no duplicate hooks', count(st(), 'PreToolUse', 'secret-guard') === 1 && count(st(), 'Stop', 'scan-gate') === 1, all(st()));
  const backups = fs.readdirSync(base).filter((f) => f.startsWith('settings.json.bak-'));
  check('settings.json is backed up before each change', backups.length >= 1);
  const un = await runFile(inst, ['--target', skills, '--settings', settingsFile, '--uninstall']);
  check('--uninstall removes the skill and only our hooks', un.code === 0 && !fs.existsSync(path.join(skills, 'leakguard')) && !/leakguard|f12-proof/.test(all(st())) && /keep-me/.test(all(st())), all(st()));
  writeTree(base, { 'skills/f12-proof/SKILL.md': '---\nname: someone-elses-skill\n---\n' });
  await runFile(inst, ['--target', skills, '--settings', settingsFile]);
  check('a foreign folder named f12-proof is left alone', fs.existsSync(path.join(skills, 'f12-proof', 'SKILL.md')));
}

console.log('\nmanifests and names');
{
  const read = (f) => JSON.parse(fs.readFileSync(path.join(repoRoot, f), 'utf8'));
  const plugin = read('.claude-plugin/plugin.json');
  const market = read('.claude-plugin/marketplace.json');
  const pkg = read('package.json');
  const hooks = read('hooks/hooks.json');
  check('plugin, marketplace and package agree on name and version', plugin.name === 'leakguard' && market.name === 'leakguard' && market.plugins[0].name === 'leakguard'
    && pkg.name === 'leakguard' && plugin.version === pkg.version && market.plugins[0].version === pkg.version, `${plugin.version} ${market.plugins[0].version} ${pkg.version}`);
  check('plugin icon exists', fs.existsSync(path.join(repoRoot, plugin.icon)));
  const installer = fs.readFileSync(path.join(repoRoot, 'install.mjs'), 'utf8');
  const matcher = installer.match(/const HOOK_MATCHER = '([^']+)'/)?.[1];
  check('installer and plugin use the same hook matcher', matcher && matcher === hooks.hooks.PreToolUse[0].matcher, `${matcher} vs ${hooks.hooks.PreToolUse[0].matcher}`);
  check('the matcher covers file tools, Bash (Linux/macOS) and PowerShell (Windows)', ['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Bash', 'PowerShell'].every((t) => new RegExp(`^(?:${matcher})$`).test(t)));
  const hookFiles = ['PreToolUse', 'Stop'].flatMap((e) => hooks.hooks[e].flatMap((g) => g.hooks.flatMap((h) => h.args)));
  check('hooks.json points at existing scripts', hookFiles.length === 2 && hookFiles.every((a) => fs.existsSync(path.join(repoRoot, a.replace('${CLAUDE_PLUGIN_ROOT}/', '')))), hookFiles.join(', '));
  // the old name may appear only where it cleans up after it
  const allowed = new Set(['install.mjs', '.gitignore', 'skills/leakguard/scripts/scan.mjs', 'README.md', 'README.pl.md', 'tests/run-tests.mjs']);
  const stray = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules'].includes(e.name)) continue;
      const abs = path.join(dir, e.name);
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (e.isDirectory()) walk(abs);
      else if (!/\.(png|jpe?g)$/i.test(e.name) && /f12-proof|F12_PROOF/.test(fs.readFileSync(abs, 'utf8')) && !allowed.has(rel)) stray.push(rel);
    }
  };
  walk(repoRoot);
  check('no leftovers of the old name f12-proof', !stray.length, stray.join(', '));
}

// ---------- done ----------

if (!KEEP) fs.rmSync(tmp, { recursive: true, force: true });
else console.log(`\nkept test files in ${tmp}`);
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
