#!/usr/bin/env node
// leakguard static scan: secrets and data-exposure risks in a web project.
// Usage: node scan.mjs [projectDir] [--json] [--out report.json] [--no-git] [--max-files N] [--focus-file list.txt] [--fix-prompt]
// Exit code: 2 = critical findings, 1 = high, 0 = nothing above medium.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  findSecrets, findWeakSecretAssignments, findClientEnvUsage, classifyEnvName, parseEnv,
  isEnvFile, isExampleFile, maskSecret, maskPII, redact, lineOf, snippet, realLookingEmails, analyzeJson, sensitiveFileReason,
  assessClientEnv, ignoredBy,
} from './lib/patterns.mjs';

const HELP = `leakguard scan – static security scan of a web project

  node scan.mjs [projectDir] [options]

  --json            print findings as JSON
  --out <file>      also write the JSON report to a file
  --no-git          skip git checks (tracked secrets, .gitignore)
  --max-files <n>   stop after n files (default 20000)
  --focus-file <f>  text file with one path per line that is always scanned (used by the Stop gate)
  --fix-prompt      end with a ready-to-paste prompt that tells an AI agent how to fix the findings
                    (with --json: added to the report as fixPrompt)

Run it after a production build so the build output (dist/, .next/static, ...) is scanned too.
Exit code 2 = critical, 1 = high, 0 = nothing above medium.`;

const argv = process.argv.slice(2);
function need(i) {
  const v = argv[i + 1];
  if (v === undefined || v.startsWith('--')) { console.error(`${argv[i]} needs a value. Run with --help for the options.`); process.exit(3); }
  return v;
}
const opts = { json: false, out: null, git: true, maxFiles: 20000, dir: '.', focusFile: null, fixPrompt: false };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  else if (a === '--json') opts.json = true;
  else if (a === '--out') opts.out = need(i++);
  else if (a === '--no-git') opts.git = false;
  else if (a === '--max-files') opts.maxFiles = Number(need(i++)) || opts.maxFiles;
  else if (a === '--focus-file') opts.focusFile = need(i++);
  else if (a === '--fix-prompt') opts.fixPrompt = true;
  else if (!a.startsWith('--')) opts.dir = a;
}

const root = path.resolve(opts.dir);
if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
  console.error(`Not a directory: ${root}`);
  process.exit(3);
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const findings = [];
const seen = new Set();
function add(sev, id, title, file, line, evidence, fix) {
  const key = `${id}|${file}|${line}|${evidence}`;
  if (seen.has(key)) return;
  seen.add(key);
  findings.push({ severity: sev, id, title, file, line, evidence, fix });
}

// ---------- project shape ----------

const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.venv', 'venv', '__pycache__', 'vendor',
  'coverage', '.cache', '.turbo', '.parcel-cache', '.gradle', 'target', 'Pods', '.idea', '.pnpm-store',
  'bower_components', '.yarn', '.terraform', '.serverless', '.angular', '.nuxt', '.expo', '.docusaurus',
  '.wrangler', '.netlify', '.leakguard', '.f12-proof', 'leakguard-fixtures']);
const BINARY_EXT = /\.(png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|svgz|woff2?|ttf|otf|eot|mp[34]|m4a|wav|ogg|webm|mov|avi|mkv|zip|gz|tgz|bz2|7z|rar|pdf|docx?|xlsx?|pptx?|wasm|exe|dll|so|dylib|bin|dat|class|jar|pyc|sqlite3?|db|rbxl|rbxm|blend|fbx|glb|gltf|heic|lockb)$/i;
const LOCKFILE = /^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Cargo\.lock|poetry\.lock|Gemfile\.lock|bun\.lock)$/;

let pkg = null;
try { pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')); } catch { /* none */ }
const deps = pkg ? { ...pkg.dependencies, ...pkg.devDependencies } : {};
const has = (name) => Object.prototype.hasOwnProperty.call(deps, name);
const serverFramework = ['express', 'fastify', 'koa', 'hono', '@nestjs/core', 'next', 'nuxt', '@sveltejs/kit', 'astro', '@remix-run/node', '@hapi/hapi'].some(has);
const spaOnly = !serverFramework && ['vite', 'react-scripts', '@vitejs/plugin-react', 'parcel', '@angular/core', 'vue'].some(has);
const staticSite = !pkg && fs.existsSync(path.join(root, 'index.html'));
const usesSupabase = has('@supabase/supabase-js') || has('@supabase/ssr') || fs.existsSync(path.join(root, 'supabase'));

// Client build output = what the browser downloads.
const CLIENT_BUILD_ROOTS = ['.next/static', '.output/public', '.svelte-kit/output/client', '.vercel/output/static', 'out', 'storybook-static'];
for (const d of ['dist', 'build', 'www', 'public_html']) {
  const p = path.join(root, d);
  if (fs.existsSync(p) && fs.statSync(p).isDirectory()) {
    const entries = fs.readdirSync(p);
    if (entries.some((e) => /\.html?$/i.test(e)) || entries.includes('assets') || entries.includes('static')) CLIENT_BUILD_ROOTS.push(d);
  }
}
const IGNORED_BUILD_PARTS = ['.next/', '.output/', '.svelte-kit/', '.vercel/'];

function contextOf(rel, head) {
  const p = rel.replace(/\\/g, '/');
  const base = path.posix.basename(p);
  if (isEnvFile(base)) return isExampleFile(base) ? 'env-example' : 'env';
  if (CLIENT_BUILD_ROOTS.some((r) => p === r || p.startsWith(`${r}/`))) return 'bundle';
  if (/(^|\/)(test|tests|__tests__|spec|fixtures|__mocks__|e2e|cypress|playwright)\//.test(p) || /\.(test|spec)\.[cm]?[jt]sx?$/.test(base)) return 'test';
  if (/\.(md|mdx|txt|rst|adoc)$/i.test(base)) return 'docs';
  if (/(^|\/)(public|static)\//.test(p) && !/(^|\/)(api|server)\//.test(p)) return 'bundle';
  if (/(^|\/)(api|server|backend|functions|lambda|routes|controllers|middleware|services|workers?|cron|jobs|scripts|prisma|migrations|db)\//.test(p)
    || /(^|\/)supabase\/functions\//.test(p) || /(^|\/)netlify\/functions\//.test(p)
    || /(\.server\.|^server\.|^app\.(js|ts|mjs)$|^index\.(js|ts|mjs)$)/.test(base) && !spaOnly && !staticSite
    || /(^|\/)pages\/api\//.test(p) || /(^|\/)app\/(.*\/)?route\.[jt]sx?$/.test(p)
    || /\.(php|py|rb|go|java|cs|rs)$/.test(base)) return 'server';
  if (/['"]use client['"]/.test(head)) return 'client';
  if (/['"]use server['"]/.test(head)) return 'server';
  if (/\.(html?|vue|svelte)$/i.test(base)) return 'client';
  if (staticSite && /\.(m?js|css)$/i.test(base)) return 'client';
  if (/(^|\/)(components|hooks|views|pages|client|frontend|composables|stores|src\/lib\/client)\//.test(p) && /\.[cm]?[jt]sx?$/.test(base)) return 'client';
  if (spaOnly && /(^|\/)src\//.test(p) && /\.[cm]?[jt]sx?$/.test(base)) return 'client';
  return 'other';
}

// ---------- walk ----------

const files = [];
function walk(dir, relDir) {
  if (files.length >= opts.maxFiles) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const rel = relDir ? `${relDir}/${e.name}` : e.name;
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      if (IGNORED_BUILD_PARTS.some((b) => `${rel}/`.startsWith(b)) && !CLIENT_BUILD_ROOTS.some((r) => rel === r || rel.startsWith(`${r}/`) || r.startsWith(`${rel}/`))) continue;
      walk(path.join(dir, e.name), rel);
    } else if (e.isFile()) {
      if (BINARY_EXT.test(e.name) || LOCKFILE.test(e.name)) continue;
      files.push(rel);
      if (files.length >= opts.maxFiles) return;
    }
  }
}
walk(root, '');
// files the Stop gate must see even when --max-files cut the walk short
if (opts.focusFile) {
  const have = new Set(files);
  let list = [];
  try { list = fs.readFileSync(opts.focusFile, 'utf8').split(/\r?\n/).filter(Boolean); } catch { /* none */ }
  for (const p of list) {
    const rel = path.relative(root, path.resolve(root, p)).split(path.sep).join('/');
    if (!rel || rel.startsWith('../') || path.isAbsolute(rel) || have.has(rel)) continue;
    try { if (!fs.statSync(path.join(root, rel)).isFile()) continue; } catch { continue; }
    have.add(rel);
    files.unshift(rel);
  }
}

// ---------- per-file checks ----------

const sev = {
  secret: { bundle: 'critical', client: 'critical', 'env-example': 'high', server: 'high', other: 'high', test: 'medium', docs: 'medium' },
};
const where = {
  bundle: 'in files the browser downloads',
  client: 'in client-side code (ends up in the JS bundle)',
  'env-example': 'in an example env file (these get committed)',
  server: 'hardcoded in server code (move to env; rotate if ever committed)',
  other: 'hardcoded in the repository (move to env; rotate if ever committed)',
  test: 'in a test file (use obvious fake values)',
  docs: 'in documentation (use obvious fake values)',
};
const sqlTables = new Map(); // table -> {file, line}
const rlsTables = new Set();
const rawHtmlFiles = [];
let mapFiles = 0;
const claudeSettingsFiles = [];

for (const rel of files) {
  const abs = path.join(root, rel);
  let stat;
  try { stat = fs.statSync(abs); } catch { continue; }
  if (stat.size > 6 * 1024 * 1024) continue;
  let text;
  try { text = fs.readFileSync(abs, 'utf8'); } catch { continue; }
  if (text.includes('\u0000')) continue;
  const base = path.basename(rel);
  const ctx = contextOf(rel, text.slice(0, 600));
  const relPosix = rel.replace(/\\/g, '/');

  if (/\.map$/.test(base) && ctx === 'bundle') mapFiles++;
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(relPosix)) claudeSettingsFiles.push(relPosix);

  // 1. env files
  if (ctx === 'env' || ctx === 'env-example') {
    for (const { name, value, line } of parseEnv(text)) {
      const c = assessClientEnv(name, value) || { client: false };
      const valueSecrets = value ? findSecrets(value).filter((s) => s.kind === 'secret') : [];
      if (c.client && c.verdict === 'secret') {
        add('critical', 'client-env-secret', `${name} is a secret but its prefix ${c.prefix} bundles it into the browser JS`, relPosix, line,
          `${name}=${value ? maskSecret(value) : '(empty)'}`, `Rename without ${c.prefix} and use it only in server code (API route / function). If this value was ever deployed, rotate it.`);
      } else if (c.client && c.verdict === 'review') {
        add('low', 'client-env-review', `${name} is bundled into the browser – confirm it is a public-by-design key`, relPosix, line, `${name}=${maskSecret(value)}`,
          'Fine only for keys meant to be public (Supabase anon, Firebase web config, Stripe pk_, restricted Maps key).');
      }
      if (ctx === 'env-example') {
        for (const s of valueSecrets) add('high', `example-${s.id}`, `${s.label} in an example env file`, relPosix, line, `${name}=${maskSecret(s.value)}`, 'Example files are committed: replace with a placeholder and rotate the key.');
      }
    }
  }

  // 2. secrets in any file
  if (ctx !== 'env') {
    for (const s of findSecrets(text)) {
      const line = lineOf(text, s.index);
      if (s.kind === 'secret') {
        let severity = sev.secret[ctx] || 'high';
        if (s.id === 'db-url-with-password' && s.local && ctx !== 'bundle') severity = 'medium';
        if (ctx === 'env-example') continue; // handled above with names
        add(severity, s.id, `${s.label} ${where[ctx]}`, relPosix, line, maskSecret(s.value),
          ctx === 'bundle' || ctx === 'client'
            ? 'Move the call to a server route/function, keep the key in a server-only env var, and rotate this key now (assume it was scraped).'
            : 'Read it from an env var (gitignored .env locally, the host\'s secret settings in production). Rotate it if it was ever committed.');
      } else if (s.id === 'google-api-key' && (ctx === 'bundle' || ctx === 'client')) {
        add('medium', s.id, 'Google API key in client code – must be restricted', relPosix, line, maskSecret(s.value),
          'If it is a Firebase or Maps key: restrict it to your domain (HTTP referrer) and to the needed APIs in Google Cloud Console. If it is used for Gemini or other paid APIs, it is a secret: move the call server-side and rotate.');
      } else if (s.id === 'hardcoded-jwt' && ['bundle', 'client', 'server', 'other'].includes(ctx)) {
        const exp = s.jwt?.payload?.exp;
        const expired = typeof exp === 'number' && exp * 1000 < Date.now();
        add(expired ? 'low' : (ctx === 'bundle' || ctx === 'client' ? 'high' : 'medium'), s.id, `Hardcoded JWT ${where[ctx]}${expired ? ' (expired)' : ''}`, relPosix, line, maskSecret(s.value),
          'Tokens must come from a login flow at runtime, never be baked into code.');
      } else if (s.id === 'db-url-dev-default' && ctx === 'bundle') {
        add('medium', s.id, 'Database URL in files the browser downloads', relPosix, line, maskSecret(s.value), 'Remove it from client code.');
      }
    }
  }

  // 3. client code reading secret env vars
  if (ctx === 'client' || ctx === 'other') {
    for (const u of findClientEnvUsage(text)) {
      if (u.kind === 'secret') {
        add(ctx === 'client' ? 'critical' : 'high', 'client-env-secret-usage', `Code reads ${u.name}: the ${u.name.split('_')[0]}_ prefix puts its value into the browser bundle`, relPosix, lineOf(text, u.index), u.name,
          'Use a server-only variable name and call the API from a server route/function.');
      }
    }
  }

  // 4. weak / fallback signing secrets
  if (['server', 'other', 'env', 'client', 'bundle'].includes(ctx)) {
    for (const w of findWeakSecretAssignments(text)) {
      const line = lineOf(text, w.index);
      if (w.id === 'secret-fallback-literal') {
        add('high', w.id, `${w.name} falls back to a hardcoded value when the env var is missing`, relPosix, line, `process.env.${w.name} || '${maskSecret(w.value)}'`,
          `Fail at startup instead: if (!process.env.${w.name}) throw new Error('${w.name} missing'). Generate it with crypto.randomBytes(48).`);
      } else if (w.id === 'jwt-literal-secret') {
        add('high', w.id, 'jwt.sign() uses a literal secret', relPosix, line, maskSecret(w.value), 'Use process.env.JWT_SECRET with a random 32+ byte value.');
      } else {
        add('high', w.id, `${w.name} uses a well-known guessable value – anyone can forge sessions/tokens`, relPosix, line, `${w.name} = '${w.value}'`,
          'Generate a random secret: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'base64url\'))" and keep it in env.');
      }
    }
  }

  // 5. code patterns
  if (ctx === 'client' || ctx === 'bundle') {
    // only in the project's own client code: library bundles may mention the word in warnings
    if (ctx === 'client' && /service_?role/i.test(text)) {
      const i = text.search(/service_?role/i);
      add('critical', 'service-role-in-client', 'Supabase service_role referenced in client code', relPosix, lineOf(text, i), redact(snippet(text, i, 12, 30)),
        'service_role bypasses RLS. Use it only in server code; the browser uses the anon/publishable key.');
    }
    if (/dangerouslySetInnerHTML|v-html=|\.innerHTML\s*=(?!\s*["'`]\s*["'`])|insertAdjacentHTML\(/.test(text) && ctx === 'client') rawHtmlFiles.push(relPosix);
    const creds = text.match(/["'`](?:admin|demo|test|user|root)@[a-z0-9.-]+\.[a-z]{2,}["'`]/i);
    // a password literal that looks like a credential, not a UI label such as password:"Password"
    const pwLiteral = /pass(?:word)?["']?\s*[:=]\s*["'`]((?=[^"'`\s]*\d)[^"'`\s]{4,}|password|admin|demo|secret|test|changeme|qwerty|letmein)["'`]/;
    if (creds && pwLiteral.test(text)) {
      add('high', 'credentials-in-client', 'Login credentials (demo/admin account) shipped to the browser', relPosix, lineOf(text, creds.index), maskPII(creds[0].slice(1, -1)), 'Remove demo accounts from client code; seed them only in local dev data.');
    }
    if (/console\.(log|debug|info)\([^)]{0,80}\b(token|password|secret|jwt|apiKey)\b/i.test(text) && ctx === 'client') {
      const i = text.search(/console\.(log|debug|info)\([^)]{0,80}\b(token|password|secret|jwt|apiKey)\b/i);
      add('low', 'console-log-secret', 'console.log of a token/password in client code', relPosix, lineOf(text, i), redact(snippet(text, i, 20, 20)), 'Remove it; DevTools console is visible to the user and to browser extensions.');
    }
  }
  if (ctx === 'bundle' && /\.(json|js|html)$/.test(base)) {
    const emails = realLookingEmails(text.replace(/\/\*[\s\S]*?\*\//g, ' ')); // ignore license/author comments
    if (emails.length >= 5) add('medium', 'emails-in-bundle', `${emails.length} distinct email addresses in a file the browser downloads – customer data?`, relPosix, null, emails.slice(0, 3).map((e) => `${e[0]}***@${e.split('@')[1]}`).join(', '), 'Personal data must come from an authorized API call, never from static files.');
    if (/\.json$/.test(base) && /(customer|client|user|order|klient|zamowien|member|subscriber|contact|lead)/i.test(base)) {
      try {
        const a = analyzeJson(JSON.parse(text));
        if (a.records >= 2 || a.sensitive.length) add('high', 'pii-json-public', `Public JSON file with personal data (${a.records} records; fields: ${[...a.sensitive, ...a.strong].slice(0, 6).join(', ')})`, relPosix, null, base, 'Move it out of the public folder and serve it through an authorized API.');
      } catch { /* not JSON */ }
    }
  }
  if (ctx === 'server' || ctx === 'other') {
    if (/origin\s*:\s*true/.test(text) && /credentials\s*:\s*true/.test(text)) {
      add('high', 'cors-reflect-credentials', 'CORS reflects any origin with credentials – any website can read your users\' data', relPosix, lineOf(text, text.search(/origin\s*:\s*true/)), `${text.match(/origin\s*:\s*true/)[0]} + ${text.match(/credentials\s*:\s*true/)[0]}`, 'List exact origins: cors({ origin: [\'https://your-site\'], credentials: true }).');
    } else if (/Access-Control-Allow-Origin["'`]?\s*[,:]\s*["'`]\*["'`]/.test(text) && /Allow-Credentials["'`]?\s*[,:]\s*["'`]?true/.test(text)) {
      add('high', 'cors-wildcard-credentials', 'CORS * together with Allow-Credentials', relPosix, null, 'Access-Control-Allow-Origin: *', 'List exact origins.');
    }
    if (/algorithms\s*:\s*\[[^\]]*["']none["']/i.test(text)) add('critical', 'jwt-alg-none', 'JWT verification accepts alg "none"', relPosix, lineOf(text, text.search(/algorithms\s*:/)), text.match(/algorithms\s*:\s*\[[^\]]*\]/i)[0], 'Allow only the algorithm you sign with, e.g. [\'HS256\'].');
    if (/\bjwt\.decode\(/.test(text) && !/\bjwt\.verify\(|jwtVerify\(/.test(text)) add('medium', 'jwt-decode-without-verify', 'jwt.decode() without jwt.verify() in this file – the signature may not be checked', relPosix, lineOf(text, text.search(/\bjwt\.decode\(/)), 'jwt.decode(', 'Use jwt.verify(token, secret, { algorithms: [...] }).');
    if (/ignoreExpiration\s*:\s*true/.test(text)) add('medium', 'jwt-ignore-expiration', 'JWT expiry is ignored', relPosix, lineOf(text, text.search(/ignoreExpiration/)), text.match(/ignoreExpiration\s*:\s*true/)[0], 'Remove it; use short-lived tokens.');
    if (/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False/.test(text)) add('medium', 'tls-verification-off', 'TLS certificate verification disabled', relPosix, lineOf(text, text.search(/rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED|verify\s*=\s*False/)), 'TLS verify off', 'Keep verification on; fix the certificate instead.');
    const price = text.match(/\b(?:req\.body|request\.body|ctx\.request\.body|args\.input|input\.body)\.(?:price|unitPrice|unit_price|total|totalPrice|total_price|amount|subtotal|discount)\b/);
    if (price && ctx === 'server') add('medium', 'client-trusted-price', `Server code reads ${price[0]} from the request – prices/totals must come from the database`, relPosix, lineOf(text, price.index), price[0], 'Look up the price server-side by product ID; validate quantity is an integer >= 1.');
  }

  // 6. database rules and migrations
  if (/(^|\/)(firestore|storage|database)\.rules$|\.rules$/.test(relPosix)) {
    const open = text.match(/allow\s+[a-z, ]+\s*:\s*if\s+true\s*;/);
    if (open) add('critical', 'firebase-rules-open', 'Firebase rules allow access to everyone (if true)', relPosix, lineOf(text, open.index), open[0], 'Check request.auth.uid against the document owner.');
    const testMode = text.match(/request\.time\s*<\s*timestamp\.date\(/);
    if (testMode) add('critical', 'firebase-test-mode', 'Firebase rules are in test mode (open to everyone until a date)', relPosix, lineOf(text, testMode.index), testMode[0], 'Replace with rules that check request.auth.');
  }
  if (base === 'database.rules.json') {
    try {
      const r = JSON.parse(text).rules || {};
      for (const k of ['.read', '.write']) if (r[k] === true || r[k] === 'true') add('critical', 'rtdb-rules-open', `Realtime Database root ${k} is open to everyone`, relPosix, null, `"${k}": true`, 'Lock the root and grant access per path with auth.uid checks.');
    } catch { /* ignore */ }
  }
  if (/\.sql$/i.test(base)) {
    for (const m of text.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?([a-z_][a-z0-9_]*)"?\.)?"?([a-z_][a-z0-9_]*)"?/gi)) {
      if (m[1] && m[1].toLowerCase() !== 'public') continue; // other schemas are not exposed through the API by default
      const name = m[2].toLowerCase();
      if (!sqlTables.has(name)) sqlTables.set(name, { file: relPosix, line: lineOf(text, m.index) });
    }
    for (const m of text.matchAll(/alter\s+table\s+(?:only\s+)?(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?\s+enable\s+row\s+level\s+security/gi)) rlsTables.add(m[1].toLowerCase());
    for (const m of text.matchAll(/alter\s+table\s+(?:only\s+)?(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?\s+disable\s+row\s+level\s+security/gi)) {
      add('critical', 'rls-disabled', `Row level security disabled on table ${m[1]}`, relPosix, lineOf(text, m.index), m[0], 'Keep RLS enabled and write policies.');
    }
    for (const m of text.matchAll(/create\s+policy[^;]*?\bon\s+(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?[^;]*?\busing\s*\(\s*true\s*\)/gis)) {
      if (/(user|profile|customer|client|order|klient|zamow|contact|message|address|payment|invoice|booking|reservation|appointment|lead|subscriber|account|member)/i.test(m[1])) {
        add('high', 'rls-policy-true', `Policy on ${m[1]} uses USING (true) – everyone can read it`, relPosix, lineOf(text, m.index), `on ${m[1]} ... using (true)`, 'Use auth.uid() = user_id (or a tenant check).');
      }
    }
    for (const m of text.matchAll(/grant\s+(?:all|select|insert|update|delete)[^;]*\bto\s+anon\b/gi)) add('high', 'grant-to-anon', 'Privileges granted to the anon role', relPosix, lineOf(text, m.index), m[0].slice(0, 80), 'Grant to anon only what public pages need, and keep RLS on.');
  }
}

// Supabase tables created without RLS
if (usesSupabase || [...sqlTables.values()].some((t) => /supabase/.test(t.file))) {
  for (const [table, loc] of sqlTables) {
    if (!rlsTables.has(table) && !/^(schema_migrations|_prisma_migrations|migrations|spatial_ref_sys)$/.test(table)) {
      add('high', 'table-without-rls', `Table ${table} is created without "enable row level security"`, loc.file, loc.line, `create table ${table}`, 'With Supabase, anyone holding the public key can read/write tables without RLS. Add: alter table public.' + table + ' enable row level security; plus policies.');
    }
  }
}
if (rawHtmlFiles.length) add('low', 'raw-html', `Raw HTML rendering in ${rawHtmlFiles.length} client file(s) – make sure user content is sanitized`, rawHtmlFiles[0], null, rawHtmlFiles.slice(0, 5).join(', '), 'Render user content as text, or sanitize with DOMPurify.');
if (mapFiles) add('medium', 'source-maps-in-build', `${mapFiles} source map file(s) in the build output`, CLIENT_BUILD_ROOTS.find((r) => fs.existsSync(path.join(root, r))) || '', null, `${mapFiles} *.map`, 'Do not deploy source maps publicly (they contain your original source). Disable them for production or upload them privately to your error tracker.');

// ---------- git and package hygiene ----------

const SENSITIVE_FILE = sensitiveFileReason;

function git(args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 15000, maxBuffer: 64 * 1024 * 1024 });
}

if (opts.git) {
  let inRepo = false;
  try { inRepo = git(['rev-parse', '--is-inside-work-tree']).trim() === 'true'; } catch { inRepo = false; }
  if (inRepo) {
    let tracked = [];
    try { tracked = git(['ls-files', '-z']).split('\0').filter(Boolean); } catch { /* ignore */ }
    const trackedSet = new Set(tracked);
    for (const f of tracked) {
      const why = SENSITIVE_FILE(f);
      if (why === '.npmrc (may contain an auth token)') {
        try { if (!/_authToken\s*=\s*[^$\s]/.test(fs.readFileSync(path.join(root, f), 'utf8'))) continue; } catch { continue; }
      }
      if (why) add('critical', 'tracked-sensitive-file', `${f} is tracked by git (${why})`, f, null, f,
        `git rm --cached "${f}", add it to .gitignore, and rotate every secret it ever contained (history and forks keep old versions).`);
    }
    for (const f of files) {
      const why = SENSITIVE_FILE(f);
      if (!why || trackedSet.has(f) || why.startsWith('.npmrc')) continue;
      let ignored = false;
      try { git(['check-ignore', '-q', '--', f]); ignored = true; } catch { ignored = false; }
      if (!ignored) add('high', 'sensitive-file-not-ignored', `${f} is not in .gitignore – "git add ." would commit it`, f, null, f, `Add it to .gitignore (see the template in rules.md).`);
    }
  } else {
    // not a git repo yet: the first "git init && git add ." must not pick these up
    const gi = fs.existsSync(path.join(root, '.gitignore')) ? fs.readFileSync(path.join(root, '.gitignore'), 'utf8') : '';
    const uncovered = files.filter((f) => SENSITIVE_FILE(f) && !SENSITIVE_FILE(f).startsWith('.npmrc') && !ignoredBy(gi, f));
    if (uncovered.length) {
      add('medium', gi ? 'sensitive-file-not-ignored' : 'no-gitignore', gi ? `${uncovered.length} sensitive file(s) not covered by .gitignore` : 'Sensitive files exist but there is no .gitignore yet',
        '.gitignore', null, uncovered.slice(0, 3).join(', '), 'Add them to .gitignore before the first commit (template in rules.md).');
    }
  }
}

for (const f of claudeSettingsFiles) {
  try {
    const t = fs.readFileSync(path.join(root, f), 'utf8');
    const s = findSecrets(t).filter((x) => x.kind === 'secret');
    if (s.length) add('high', 'secret-in-claude-settings', `${f} contains ${s.length} secret(s) saved inside approved commands`, f, lineOf(t, s[0].index), maskSecret(s[0].value),
      'Remove those permission entries, rotate the keys, and use $ENV_VARS in commands instead of literal values.');
  } catch { /* ignore */ }
}

if (pkg && !pkg.private) {
  // npm reads .npmignore, or .gitignore when there is no .npmignore, and always skips .npmrc
  const ignoreFile = ['.npmignore', '.gitignore'].map((n) => path.join(root, n)).find((p) => fs.existsSync(p));
  const ignoreText = ignoreFile ? fs.readFileSync(ignoreFile, 'utf8') : '';
  const risky = files.filter((f) => SENSITIVE_FILE(f) && !SENSITIVE_FILE(f).startsWith('.npmrc') && !ignoredBy(ignoreText, f));
  if (!pkg.files && risky.length) {
    add('medium', 'npm-publish-risk', 'package.json has no "files" allowlist – npm publish would include local secret files', 'package.json', null, risky.slice(0, 3).join(', '),
      'Add "files": ["dist"] (or set "private": true) and check with npm pack --dry-run before publishing.');
  }
}

// ---------- output ----------

findings.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length]));
const status = counts.critical || counts.high ? 'FAIL' : 'PASS';
const report = {
  tool: 'leakguard scan', root, scannedFiles: files.length, status,
  project: { packageJson: !!pkg, spaOnly, staticSite, serverFramework, usesSupabase, clientBuildRoots: CLIENT_BUILD_ROOTS.filter((r) => fs.existsSync(path.join(root, r))) },
  counts, findings,
};
const loc = (f) => `${f.file || '.'}${f.line ? `:${f.line}` : ''}`;

/** A copy-paste block for an AI coding agent. Evidence is already masked; paths are relative to the project. */
function fixPrompt() {
  const list = findings.filter((f) => f.severity !== 'info');
  if (!list.length) return 'leakguard found nothing to fix (static checks only). Ask your agent to run the leak test against the running site next.';
  const MAX = 30;
  const out = [
    `Fix the security problems that leakguard (a static scan) found in this project ("${path.basename(root)}").`,
    'Rules for the fix:',
    '- Fix every CRITICAL and HIGH finding. Fix MEDIUM ones too, unless one is intended; then say why in one sentence.',
    '- Never print, log or paste real secret values. Move secrets to server-only environment variables in a gitignored .env',
    '  and read them only in server code; the browser gets data through your own API route, never the key.',
    '- Treat every key that reached client code, git history or a published package as leaked: list the keys I must rotate.',
    '- Access to data is checked on the server for every request (who is this, may they see this record), not in the UI.',
    '- Do not silence the scanner: no deleting checks, renaming variables to dodge it, or adding files to ignore lists.',
    '- Keep the app working for legitimate users and tell me what you changed, file by file.',
    '',
    'Findings:',
  ];
  list.slice(0, MAX).forEach((f, i) => {
    out.push(`${i + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
    out.push(`   where: ${loc(f)}`);
    if (f.evidence) out.push(`   evidence (masked): ${f.evidence}`);
    if (f.fix) out.push(`   suggested fix: ${f.fix}`);
  });
  if (list.length > MAX) out.push(`... and ${list.length - MAX} more: run the scan again after these are fixed.`);
  out.push('', 'When you are done, run the scan again and repeat until it reports PASS:', '  npx github:LUTEKal/leakguard scan .');
  return out.join('\n');
}

/** The end-of-scan summary: a fixed-width box that reads well in a terminal screenshot. */
function summaryBox() {
  const W = 72;
  const color = process.stdout.isTTY && !('NO_COLOR' in process.env);
  const paint = (s, code) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const fit = (s) => (s.length > W - 2 ? `${s.slice(0, W - 3)}…` : s.padEnd(W - 2));
  const row = (s = '', code = null) => `│ ${code ? paint(fit(s), code) : fit(s)} │`;
  const SEV_COLOR = { critical: '1;31', high: '31', medium: '33', low: '36', info: '2' };
  const top = findings.filter((f) => f.severity !== 'info').slice(0, 4);
  const lines = [
    `╭${'─'.repeat(W)}╮`,
    row(`leakguard scan · ${path.basename(root)} · ${files.length} files`),
    row(`${status}   critical ${counts.critical} · high ${counts.high} · medium ${counts.medium} · low ${counts.low}`, status === 'FAIL' ? '1;31' : '1;32'),
    `├${'─'.repeat(W)}┤`,
  ];
  if (!top.length) {
    lines.push(row('No findings in the static checks.'));
  } else {
    for (const f of top) {
      lines.push(row(`${f.severity.toUpperCase().padEnd(9)} ${f.title}`, SEV_COLOR[f.severity]));
      lines.push(row(`${' '.repeat(10)}${loc(f)}`, '2'));
    }
    const rest = findings.filter((f) => f.severity !== 'info').length - top.length;
    if (rest > 0) lines.push(row(`… and ${rest} more above`));
  }
  lines.push(`├${'─'.repeat(W)}┤`);
  if (status === 'FAIL') lines.push(row(opts.fixPrompt ? 'Fix CRITICAL and HIGH first. The fix prompt for your AI is below.' : 'Fix CRITICAL and HIGH first. Add --fix-prompt for an AI fix prompt.'));
  else lines.push(row('Static checks only: also run the leak test on the running site.'));
  lines.push(`╰${'─'.repeat(W)}╯`);
  return lines.join('\n');
}

if (opts.fixPrompt) report.fixPrompt = fixPrompt();
if (opts.out) fs.writeFileSync(opts.out, JSON.stringify(report, null, 2));
if (opts.json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`leakguard scan: ${root}`);
  console.log(`files scanned: ${files.length}; client build output: ${report.project.clientBuildRoots.join(', ') || 'none found (build first to scan what the browser gets)'}`);
  console.log(`critical ${counts.critical} | high ${counts.high} | medium ${counts.medium} | low ${counts.low}\n`);
  for (const f of findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.title}`);
    console.log(`  at: ${loc(f)}`);
    if (f.evidence) console.log(`  evidence: ${f.evidence}`);
    if (f.fix) console.log(`  fix: ${f.fix}`);
  }
  if (!findings.length) console.log('No findings. This covers static patterns only – run the leak test (probe.mjs) against the running site too.');
  console.log(`\n${summaryBox()}`);
  if (opts.fixPrompt) {
    console.log('\n───── leakguard fix prompt: copy everything between the lines into your AI agent ─────');
    console.log(report.fixPrompt);
    console.log('───── end of leakguard fix prompt ─────');
  }
}
process.exit(counts.critical ? 2 : counts.high ? 1 : 0);
