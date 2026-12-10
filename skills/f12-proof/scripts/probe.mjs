#!/usr/bin/env node
// f12-proof probe: read-only "normal user" leak test against YOUR OWN site.
// Usage: node probe.mjs --base http://localhost:3000 [--config probe.json] [--out report.json]
// Exit code: 2 = critical findings, 1 = high, 0 = nothing above medium, 3 = could not run.
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  findSecrets, decodeJwt, crackWeakJwt, analyzeJson, realLookingEmails, maskSecret, maskPII, isLocalHost, isSafePath,
} from './lib/patterns.mjs';

const HELP = `f12-proof probe – read-only leak test of your own running site

  node probe.mjs --base <url> [options]

  --config <file>     probe.json with users A/B, canaries, endpoints (see references/leak-test.md)
  --out <file>        write the JSON report
  --json              print the JSON report instead of text
  --confirm-owner     required for hosts other than localhost / 127.0.0.1 / *.localhost / *.test /
                      private IPs. Use it only after the user confirmed in chat that they own the host.
  --login-test        also check login rate limiting (needs "login" in the config; up to 20 requests)
  --write-tests       also run the write tests from "writeTests" in the config: changing/deleting B's
                      test records as A and without login, role/admin fields in A's profile update,
                      CSRF, order quantity and client-sent price. Changes test data – up to 40 requests.
  --confirm-staging   required with --write-tests on non-local hosts. Use it only after the user
                      confirmed in chat that the host is a staging/test deployment with test data only.
  --max-pages <n>     pages to crawl (default 8)
  --max-assets <n>    scripts/styles to download (default 80)
  --timeout <ms>      per request (default 10000)

Only GET/HEAD/OPTIONS requests are sent, except the opt-in login test and write tests.`;

// ---------- args ----------

const argv = process.argv.slice(2);
const opt = { base: null, config: null, out: null, json: false, confirmOwner: false, loginTest: false, writeTests: false, confirmStaging: false, maxPages: 8, maxAssets: 80, timeout: 10000 };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  else if (a === '--base') opt.base = argv[++i];
  else if (a === '--config') opt.config = argv[++i];
  else if (a === '--out') opt.out = argv[++i];
  else if (a === '--json') opt.json = true;
  else if (a === '--confirm-owner') opt.confirmOwner = true;
  else if (a === '--login-test') opt.loginTest = true;
  else if (a === '--write-tests') opt.writeTests = true;
  else if (a === '--confirm-staging') opt.confirmStaging = true;
  else if (a === '--max-pages') opt.maxPages = Number(argv[++i]) || opt.maxPages;
  else if (a === '--max-assets') opt.maxAssets = Number(argv[++i]) || opt.maxAssets;
  else if (a === '--timeout') opt.timeout = Number(argv[++i]) || opt.timeout;
}

let cfg = {};
if (opt.config) {
  try { cfg = JSON.parse(fs.readFileSync(opt.config, 'utf8')); } catch (e) { fail(`Cannot read config ${opt.config}: ${e.message}`); }
}
const baseRaw = opt.base || cfg.base;
if (!baseRaw) fail('Missing --base <url> (or "base" in the config).');
let BASE;
try { BASE = new URL(baseRaw); } catch { fail(`Invalid URL: ${baseRaw}`); }
if (!/^https?:$/.test(BASE.protocol)) fail('Only http(s) URLs.');
const ORIGIN = BASE.origin;

const LOCAL = isLocalHost(BASE.hostname);
if (!LOCAL && !opt.confirmOwner) {
  fail(`${BASE.hostname} is not a local/test host. Ask the user to confirm in chat that they own it, then rerun with --confirm-owner.`);
}
if (opt.writeTests) {
  if (!cfg.writeTests || typeof cfg.writeTests !== 'object') fail('--write-tests needs a "writeTests" section in the config (see references/leak-test.md).');
  if (!LOCAL && !opt.confirmStaging) {
    fail(`--write-tests changes data. ${BASE.hostname} is not a local host: ask the user to confirm in chat that it is a staging/test deployment with test data only, then add --confirm-staging. Never on production.`);
  }
}

function fail(msg) { console.error(`f12-proof probe: ${msg}`); process.exit(3); }

// ---------- findings ----------

const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const findings = [];
const seen = new Set();
function add(severity, id, title, where, evidence, fix) {
  const k = `${id}|${where}|${title}`;
  if (seen.has(k)) return;
  seen.add(k);
  findings.push({ severity, id, title, where, evidence, fix });
}
const coverage = { pages: [], assets: 0, sourceMaps: 0, endpointsAnon: [], endpointsAsUser: [], exposedFilesChecked: 0, supabaseTables: [], firebase: [], jwtsChecked: 0, loginTest: 'not run' };

// ---------- http ----------

const UA = 'f12-proof-probe/0.1 (local security self-test)';
const MAX_BODY = 8 * 1024 * 1024;
async function readCapped(res) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(Buffer.from(value));
    size += value.length;
    if (size >= MAX_BODY) { await reader.cancel().catch(() => {}); break; } // big dumps/videos: the start is enough
  }
  return Buffer.concat(chunks);
}
async function req(url, { method = 'GET', headers = {}, body } = {}) {
  const started = Date.now();
  try {
    const res = await fetch(url, { method, headers: { 'User-Agent': UA, ...headers }, body, redirect: 'manual', signal: AbortSignal.timeout(opt.timeout) });
    const buf = await readCapped(res);
    const text = buf.subarray(0, MAX_BODY).toString('utf8');
    let json;
    const ct = res.headers.get('content-type') || '';
    if (/json/.test(ct) || /^\s*[[{]/.test(text.slice(0, 2))) { try { json = JSON.parse(text); } catch { /* not json */ } }
    return { status: res.status, headers: res.headers, text, json, ct, ms: Date.now() - started, raw: buf };
  } catch (e) {
    return { status: 0, error: e.name === 'TimeoutError' ? 'timeout' : e.message, headers: new Headers(), text: '', ct: '' };
  }
}
const hash = (s) => crypto.createHash('sha1').update(s || '').digest('hex');
// 2xx responses that are really errors / empty ("{error: 'forbidden'}", "[]", "{}")
function looksLikeError(r) {
  if (r.text.trim().length <= 2) return true;
  if (r.json && typeof r.json === 'object' && !Array.isArray(r.json)) {
    const keys = Object.keys(r.json);
    return keys.length > 0 && keys.every((k) => /^(error|errors|message|msg|detail|status|statusCode|code|success|ok|reason)$/i.test(k));
  }
  return false;
}
const abs = (u, from = ORIGIN) => { try { return new URL(u, from).toString(); } catch { return null; } };
const sameOrigin = (u) => { try { return new URL(u).origin === ORIGIN; } catch { return false; } };

function authHeaders(user) {
  if (!user) return {};
  const h = { ...(user.headers || {}) };
  if (user.cookie) h.Cookie = user.cookie;
  if (user.bearer) h.Authorization = `Bearer ${user.bearer}`;
  return h;
}

const canaries = (cfg.canaries || []).filter((c) => typeof c === 'string' && c.trim().length >= 4);
function canariesIn(text) {
  if (!text || !canaries.length) return [];
  const t = text.toLowerCase();
  return canaries.filter((c) => t.includes(c.toLowerCase()));
}

// ---------- 1. crawl as an anonymous visitor ----------

const home = await req(ORIGIN + BASE.pathname + BASE.search);
if (home.status === 0) fail(`Cannot reach ${BASE.href} (${home.error}). Is the site running?`);
const fallback = await req(`${ORIGIN}/f12proof-${crypto.randomBytes(6).toString('hex')}`);
const fallbackHash = fallback.status >= 200 && fallback.status < 300 ? hash(fallback.text) : null;
const homeHash = hash(home.text);
const looksLikeFallback = (r) => r.status >= 200 && r.status < 300 && (hash(r.text) === fallbackHash || hash(r.text) === homeHash);

const pageUrls = [BASE.href, ...(cfg.pages || []).map((p) => abs(p)).filter(Boolean)];
const assetUrls = new Set();
const discoveredEndpoints = new Set();
const backend = { supabaseUrl: cfg.supabase?.url || null, supabaseKey: cfg.supabase?.anonKey || null, rtdb: null, projectId: null, bucket: null };
const foundJwts = new Set();

function inspectText(text, where, kind) {
  // secrets
  for (const s of findSecrets(text)) {
    if (s.kind === 'secret') {
      add('critical', `exposed-${s.id}`, `${s.label} visible to every visitor`, where, maskSecret(s.value), 'Move the call that needs it to the server, keep the key in a server-only env var, rotate it now.');
    } else if (s.id === 'google-api-key') {
      add('medium', 'google-api-key', 'Google API key in the page – verify it is restricted', where, maskSecret(s.value), 'Restrict to your domain (HTTP referrer) and needed APIs; if it is a Gemini/AI key, move it server-side and rotate.');
    } else if (s.id === 'hardcoded-jwt') {
      foundJwts.add(s.value);
      add('high', 'hardcoded-jwt', 'A JWT is embedded in the page or bundle', where, maskSecret(s.value), 'Tokens must be issued at login, never shipped in code.');
    } else if (s.id === 'supabase-anon-key' || s.id === 'supabase-publishable-key') {
      backend.supabaseKey = backend.supabaseKey || s.value;
    }
  }
  const sb = text.match(/https:\/\/[a-z0-9]{20}\.supabase\.co/);
  if (sb) backend.supabaseUrl = backend.supabaseUrl || sb[0];
  const rtdb = text.match(/https:\/\/[a-z0-9-]+\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)/);
  if (rtdb) backend.rtdb = backend.rtdb || rtdb[0];
  // projectId is also used by Sanity, Algolia & co.: only trust it inside a Firebase config
  const pid = text.match(/projectId["']?\s*:\s*["']([a-z0-9-]{4,})["']/);
  if (pid && /(authDomain|firebaseapp\.com|messagingSenderId|firebasestorage|appspot\.com)/.test(text.slice(Math.max(0, pid.index - 600), pid.index + 600))) {
    backend.projectId = backend.projectId || pid[1];
  }
  const bucket = text.match(/storageBucket["']?\s*:\s*["']([a-z0-9.-]+\.(?:appspot\.com|firebasestorage\.app))["']/);
  if (bucket) backend.bucket = backend.bucket || bucket[1];

  // endpoints
  for (const m of text.matchAll(/["'`]((?:https?:\/\/[^"'`\s]+)?\/(?:api|rest|graphql|v1|v2|admin|auth|users?|customers?|clients?|orders?|accounts?|profiles?|members?|bookings?|messages?)(?:\/[^"'`\s?#]*)?)(?:\?[^"'`\s]*)?["'`]/g)) {
    const u = m[1];
    if (/\$\{|:\w|\{|\*|\s/.test(u)) continue;
    const full = abs(u);
    if (full && sameOrigin(full) && isSafePath(full) && !/\.(js|css|png|svg|jpg|map)$/.test(full)) discoveredEndpoints.add(full.replace(/\/$/, ''));
  }

  // personal data in what every visitor downloads
  const hit = canariesIn(text);
  if (hit.length) add('critical', 'canary-in-page', `Test customer B's data is visible to anonymous visitors (${kind})`, where, hit.join(', '), 'Remove personal data from page source/bundles; load it only through authorized API calls.');
  if (kind !== 'script') {
    const emails = realLookingEmails(text);
    if (emails.length >= 3) add('high', 'emails-in-page', `${emails.length} email addresses in the page source`, where, emails.slice(0, 3).map(maskPII).join(', '), 'Show names/emails of other people only to those who may see them; mask them on public pages.');
  }
}

function inspectJsonIsland(jsonText, where) {
  let data;
  try { data = JSON.parse(jsonText); } catch { return; }
  const a = analyzeJson(data);
  if (a.sensitive.length) add('critical', 'sensitive-in-page-data', `Page data embedded in HTML contains ${a.sensitive.join(', ')}`, where, a.sensitive.join(', '), 'Pass only display fields to the page (SSR props / loaders / initial state).');
  if (a.records >= 2) add('high', 'pii-in-page-data', `Page data embedded in HTML contains personal data of ${a.records} records (${a.strong.slice(0, 5).join(', ')})`, where, a.strong.join(', '), 'Pass only what this visitor may see; never whole lists of customers.');
}

const visited = new Set();
async function crawlPage(url, res) {
  if (visited.has(url) || visited.size >= opt.maxPages) return;
  visited.add(url);
  const r = res || await req(url);
  if (r.status < 200 || r.status >= 400 || !/html/.test(r.ct || 'text/html')) return;
  coverage.pages.push(new URL(url).pathname);
  const html = r.text;
  inspectText(html, new URL(url).pathname, 'html');
  for (const m of html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)) { const u = abs(m[1], url); if (u && sameOrigin(u)) assetUrls.add(u); }
  for (const m of html.matchAll(/<link\b[^>]*\bhref=["']([^"']+\.(?:m?js|css)(?:\?[^"']*)?)["']/gi)) { const u = abs(m[1], url); if (u && sameOrigin(u)) assetUrls.add(u); }
  for (const m of html.matchAll(/<script\b(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1];
    const body = m[2].trim();
    if (!body) continue;
    if (/application\/(ld\+)?json/.test(attrs) || /id=["']__NEXT_DATA__["']/.test(attrs)) inspectJsonIsland(body, `${new URL(url).pathname} (inline JSON)`);
    const state = body.match(/window\.__[A-Z0-9_]+__\s*=\s*(\{[\s\S]*\})\s*;?\s*$/);
    if (state) inspectJsonIsland(state[1], `${new URL(url).pathname} (window state)`);
  }
  for (const m of html.matchAll(/<!--([\s\S]*?)-->/g)) {
    if (/(password|passwd|secret|api[_-]?key|token|todo|fixme|admin|haslo|hasło)/i.test(m[1]) && m[1].length < 2000) {
      add('low', 'html-comment', 'HTML comment with sensitive-sounding text', new URL(url).pathname, m[1].trim().slice(0, 100), 'Remove developer comments from production HTML.');
    }
  }
  for (const m of html.matchAll(/<a\b[^>]*\bhref=["']([^"'#?]+)["']/gi)) {
    const u = abs(m[1], url);
    if (u && sameOrigin(u) && isSafePath(u) && !/\.(png|jpe?g|gif|svg|webp|pdf|zip|css|js|xml|txt|ico)$/i.test(u) && pageUrls.length < opt.maxPages * 3) pageUrls.push(u.replace(/\/$/, '') || u);
  }
}

await crawlPage(pageUrls[0], home);
for (const u of pageUrls.slice(1)) { if (visited.size >= opt.maxPages) break; await crawlPage(u); }

// download scripts (and the chunks they import)
const doneAssets = new Set();
let mapTries = 0;
while (doneAssets.size < opt.maxAssets) {
  const next = [...assetUrls].find((u) => !doneAssets.has(u));
  if (!next) break;
  doneAssets.add(next);
  const r = await req(next);
  if (r.status !== 200) continue;
  coverage.assets++;
  const path = new URL(next).pathname;
  const isJs = /javascript|ecmascript/.test(r.ct) || /\.m?js(\?|$)/.test(next);
  inspectText(r.text, path, isJs ? 'script' : 'style');
  if (!isJs) continue;
  for (const m of r.text.matchAll(/(?:import\(\s*|from\s*|["'`])((?:\.{1,2}\/|\/)[^"'`\s()]+?\.m?js)["'`]/g)) {
    const u = abs(m[1], next);
    if (u && sameOrigin(u)) assetUrls.add(u);
  }
  const sm = r.text.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m);
  let mapUrl = null;
  if (sm && !sm[1].startsWith('data:')) mapUrl = abs(sm[1], next);
  else if (!sm && mapTries < 15) { mapUrl = `${next.split('?')[0]}.map`; mapTries++; }
  if (mapUrl && sameOrigin(mapUrl)) {
    const mr = await req(mapUrl);
    if (mr.status === 200 && mr.json && Array.isArray(mr.json.sources)) {
      coverage.sourceMaps++;
      const withSource = Array.isArray(mr.json.sourcesContent) && mr.json.sourcesContent.some(Boolean);
      add('medium', 'public-source-map', `Public source map${withSource ? ' with your original source code' : ''}`, new URL(mapUrl).pathname, `${mr.json.sources.length} source files`, 'Disable production source maps or upload them privately to your error tracker.');
      if (withSource) inspectText(mr.json.sourcesContent.filter(Boolean).join('\n'), `${new URL(mapUrl).pathname} (original sources)`, 'script');
    }
  }
}

// ---------- 2. exposed files ----------

const EXPOSED = [
  ['/.env', /^[A-Z_][A-Z0-9_]*\s*=/m, 'critical'],
  ['/.env.local', /^[A-Z_][A-Z0-9_]*\s*=/m, 'critical'],
  ['/.env.production', /^[A-Z_][A-Z0-9_]*\s*=/m, 'critical'],
  ['/.env.development', /^[A-Z_][A-Z0-9_]*\s*=/m, 'critical'],
  ['/.git/HEAD', /^ref: refs\//, 'critical'],
  ['/.git/config', /\[core\]/, 'critical'],
  ['/.claude/settings.local.json', /"permissions"/, 'critical'],
  ['/.npmrc', /_authToken|registry\s*=/, 'high'],
  ['/backup.sql', /(CREATE TABLE|INSERT INTO)/i, 'critical'],
  ['/dump.sql', /(CREATE TABLE|INSERT INTO)/i, 'critical'],
  ['/db.sql', /(CREATE TABLE|INSERT INTO)/i, 'critical'],
  ['/database.sqlite', /^SQLite format 3/, 'critical'],
  ['/db.sqlite', /^SQLite format 3/, 'critical'],
  ['/data.db', /^SQLite format 3/, 'critical'],
  ['/prisma/dev.db', /^SQLite format 3/, 'critical'],
  ['/docker-compose.yml', /^\s*services\s*:/m, 'high'],
  ['/config.php.bak', /<\?php/, 'critical'],
  ['/wp-config.php.bak', /<\?php/, 'critical'],
  ['/server.js', /(require\(|import\s.+from|express\(|createServer)/, 'high'],
  ['/.DS_Store', /Bud1/, 'low'],
  ['/package.json', /"(dependencies|scripts)"\s*:/, 'low'],
];
for (const [p, sig, severity] of EXPOSED) {
  const r = await req(ORIGIN + p);
  coverage.exposedFilesChecked++;
  if (r.status !== 200 || looksLikeFallback(r)) continue;
  if (!sig.test(r.text.slice(0, 4000))) continue;
  const secrets = findSecrets(r.text).filter((s) => s.kind === 'secret').length;
  add(severity, 'exposed-file', `${p} is downloadable by anyone${secrets ? ` (${secrets} secret(s) inside)` : ''}`, p, `HTTP 200, ${r.text.length} bytes`, 'Serve only the build output folder; never the project root. Rotate any secret that was in it.');
}

// ---------- 3. headers, cookies, CORS ----------

const h = home.headers;
const https = BASE.protocol === 'https:';
const csp = h.get('content-security-policy');
if (!csp) add('medium', 'no-csp', 'No Content-Security-Policy header', '/', 'missing', 'Add a CSP (rules.md section 7) to limit what injected scripts can do.');
if (!h.get('x-frame-options') && !(csp && /frame-ancestors/.test(csp))) add('medium', 'no-frame-protection', 'Page can be framed by other sites (clickjacking)', '/', 'no X-Frame-Options / frame-ancestors', "Add CSP frame-ancestors 'none' (or X-Frame-Options: DENY).");
if (https && !h.get('strict-transport-security')) add('medium', 'no-hsts', 'No Strict-Transport-Security header', '/', 'missing', 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.');
if (!/nosniff/i.test(h.get('x-content-type-options') || '')) add('low', 'no-nosniff', 'No X-Content-Type-Options: nosniff', '/', 'missing', 'Add X-Content-Type-Options: nosniff.');
if (!h.get('referrer-policy')) add('low', 'no-referrer-policy', 'No Referrer-Policy header', '/', 'missing', 'Add Referrer-Policy: strict-origin-when-cross-origin.');
if (h.get('x-powered-by')) add('low', 'x-powered-by', 'Server announces its framework', '/', `X-Powered-By: ${h.get('x-powered-by')}`, 'Remove X-Powered-By.');
const setCookies = typeof h.getSetCookie === 'function' ? h.getSetCookie() : [];
for (const c of setCookies) {
  const name = c.split('=')[0].trim();
  if (!/(sess|token|auth|jwt|sid|login|remember)/i.test(name)) continue;
  const missing = [];
  if (!/;\s*httponly/i.test(c)) missing.push('HttpOnly');
  if (https && !/;\s*secure/i.test(c)) missing.push('Secure');
  if (!/;\s*samesite=/i.test(c)) missing.push('SameSite');
  if (missing.length) add('medium', 'cookie-flags', `Session cookie ${name} without ${missing.join(', ')}`, '/', name, 'Set-Cookie with HttpOnly; Secure; SameSite=Lax.');
}

const EVIL = 'https://evil-f12proof.example';
async function corsCheck(url, label) {
  const r = await req(url, { headers: { Origin: EVIL } });
  const acao = r.headers.get('access-control-allow-origin');
  const acac = r.headers.get('access-control-allow-credentials');
  if (acao === EVIL && /true/i.test(acac || '')) add('high', 'cors-reflect', `${label} allows any website to read responses with the user's cookies`, new URL(url).pathname, `ACAO: ${acao}, ACAC: ${acac}`, 'Allow only your own origins.');
  else if (acao === EVIL) add('medium', 'cors-reflect-no-cred', `${label} reflects any Origin`, new URL(url).pathname, `ACAO: ${acao}`, 'Allow only your own origins.');
}
await corsCheck(BASE.href, 'The site');

// ---------- 4. API endpoints ----------

function judgeAnonymous(r, url, isPublic) {
  const where = new URL(url).pathname + new URL(url).search;
  if (r.status < 200 || r.status >= 300 || looksLikeFallback(r)) return;
  const hit = canariesIn(r.text);
  if (hit.length) { add('critical', 'anon-canary', `Anyone without logging in gets test customer B's data from ${where}`, where, hit.join(', '), 'Require a session and check ownership on the server.'); return; }
  if (r.json === undefined) return;
  const a = analyzeJson(r.json);
  if (a.sensitive.length) add('critical', 'anon-sensitive', `Anyone without logging in gets ${a.sensitive.join(', ')} from ${where}`, where, a.sensitive.join(', '), 'Require auth; never return secrets or hashes; select only display fields.');
  else if (!isPublic && a.records >= 2) add('high', 'anon-pii-list', `Anyone without logging in gets personal data of ${a.records} records from ${where}`, where, a.strong.join(', '), 'Require auth and return only the caller\'s own records.');
  else if (!isPublic && a.records === 1) add('medium', 'anon-pii-record', `Anonymous request returns a record with personal data at ${where}`, where, a.strong.join(', '), 'Check whether this should be public; usually it should require a session.');
}

const configEndpoints = (cfg.endpoints || []).filter((e) => e && e.path);
const anonTargets = new Map();
for (const e of configEndpoints) if ((e.method || 'GET').toUpperCase() === 'GET') anonTargets.set(abs(e.path), e);
for (const u of [...discoveredEndpoints].slice(0, 40)) if (!anonTargets.has(u)) anonTargets.set(u, { path: new URL(u).pathname, discovered: true });

let firstApi = null;
for (const [url, e] of anonTargets) {
  const r = await req(url, { headers: { Accept: 'application/json' } });
  coverage.endpointsAnon.push(`${new URL(url).pathname} → ${r.status || r.error}`);
  if (!firstApi && r.status >= 200 && r.status < 300 && r.json !== undefined) firstApi = url;
  if (e.owner && r.status >= 200 && r.status < 300 && !looksLikeFallback(r)) {
    const hit = canariesIn(r.text);
    if (hit.length || !looksLikeError(r)) {
      add(hit.length ? 'critical' : 'high', 'anon-owned-resource', `${new URL(url).pathname} (belongs to user ${e.owner}) is readable without logging in`, new URL(url).pathname,
        hit.length ? `B's data in response: ${hit.join(', ')}` : `HTTP ${r.status} with content – confirm manually`, 'Require a session and check that the record belongs to the caller.');
    }
    continue;
  }
  judgeAnonymous(r, url, !!e.public);
}
if (firstApi) await corsCheck(firstApi, 'The API');

// as user A: B's records, lists, over-fetching
const users = cfg.users || {};
if (users.A) {
  for (const e of configEndpoints) {
    if ((e.method || 'GET').toUpperCase() !== 'GET') continue;
    const url = abs(e.path);
    const r = await req(url, { headers: { Accept: 'application/json', ...authHeaders(users.A) } });
    coverage.endpointsAsUser.push(`A ${new URL(url).pathname} → ${r.status || r.error}`);
    if (r.status < 200 || r.status >= 300 || looksLikeFallback(r)) continue;
    const where = new URL(url).pathname;
    const hit = canariesIn(r.text);
    if (e.owner === 'B') {
      if (hit.length) add('critical', 'idor', `User A can open user B's record at ${where}`, where, `B's data in response: ${hit.join(', ')}`, 'Load the record and compare its owner with the session user on every request (rules.md section 3).');
      else if (!looksLikeError(r)) add('high', 'idor-suspected', `User A gets HTTP ${r.status} with content for user B's record at ${where} (no canary in it – confirm manually)`, where, `HTTP ${r.status}, ${r.text.length} bytes`, 'Compare the record owner with the session user; return 404 otherwise.');
      continue;
    }
    if (hit.length) { add('critical', 'cross-user-leak', `User A gets user B's data from ${where}`, where, hit.join(', '), 'Filter by the session user on the server (where user_id = current user).'); continue; }
    if (r.json !== undefined) {
      const a = analyzeJson(r.json);
      if (a.sensitive.length) add('medium', 'over-fetching', `${where} sends ${a.sensitive.join(', ')} to the browser`, where, a.sensitive.join(', '), 'Never return password hashes, tokens or secrets; select display fields only.');
    }
  }
}

// ---------- 5. tokens ----------

const jwts = new Set(foundJwts);
for (const u of Object.values(users)) {
  if (u?.bearer && /^eyJ/.test(u.bearer)) jwts.add(u.bearer);
  for (const part of String(u?.cookie || '').split(';')) { const v = part.split('=').slice(1).join('=').trim(); if (/^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$/.test(v)) jwts.add(v); }
}
for (const t of cfg.jwts || []) jwts.add(t);
if (cfg.supabase?.userJwt) jwts.add(cfg.supabase.userJwt);
for (const t of jwts) {
  const d = decodeJwt(t);
  if (!d) continue;
  coverage.jwtsChecked++;
  if (String(d.header.alg).toLowerCase() === 'none') add('critical', 'jwt-alg-none', 'A JWT uses alg "none" (unsigned)', 'token', maskSecret(t), 'Sign tokens and accept only your algorithm.');
  const weak = crackWeakJwt(t);
  if (weak) add('critical', 'jwt-weak-secret', `JWTs are signed with the guessable secret "${weak}" – anyone can forge an admin token`, 'token', `alg ${d.header.alg}, secret "${weak}"`, 'Generate a random 32+ byte secret in env and log everyone out (rotate).');
  const a = analyzeJson(d.payload);
  if (a.sensitive.length) add('medium', 'jwt-sensitive-payload', `JWT payload contains ${a.sensitive.join(', ')} (anyone holding the token can read it)`, 'token', a.sensitive.join(', '), 'Keep only an ID and roles in the token.');
  if (!d.payload.exp) add('low', 'jwt-no-exp', 'JWT without expiry (exp)', 'token', 'no exp', 'Use short-lived access tokens.');
}
if (cfg.meEndpoint && users.A?.bearer && /^eyJ/.test(users.A.bearer)) {
  const d = decodeJwt(users.A.bearer);
  if (d) {
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const noneToken = `${enc({ alg: 'none', typ: 'JWT' })}.${enc(d.payload)}.`;
    const ok = (x) => x.status >= 200 && x.status < 300 && !looksLikeFallback(x) && !looksLikeError(x);
    const anon = await req(abs(cfg.meEndpoint), { headers: { Accept: 'application/json' } });
    const r = await req(abs(cfg.meEndpoint), { headers: { Authorization: `Bearer ${noneToken}`, Accept: 'application/json' } });
    if (ok(anon)) coverage.jwtNoneTest = `skipped: ${cfg.meEndpoint} also answers without a token`;
    else if (ok(r)) add('critical', 'jwt-none-accepted', 'The API accepts an unsigned (alg none) token', cfg.meEndpoint, `HTTP ${r.status} with a forged token (HTTP ${anon.status} without one)`, 'Verify signatures with a fixed algorithm list.');
  }
}

// ---------- 6. Supabase / Firebase read with the public key ----------

// The anon JWT names its project ("ref"); don't pair a key with a different project's URL.
if (backend.supabaseUrl && backend.supabaseKey) {
  const ref = decodeJwt(backend.supabaseKey)?.payload?.ref;
  if (ref && !backend.supabaseUrl.includes(`//${ref}.`)) {
    coverage.supabaseTables.push(`skipped: the key found belongs to project ${ref}, the URL found is ${backend.supabaseUrl}`);
    backend.supabaseKey = null;
  }
}
const GUESS_TABLES = ['users', 'profiles', 'customers', 'clients', 'orders', 'order_items', 'payments', 'invoices', 'messages', 'contacts', 'leads', 'subscribers', 'newsletter', 'addresses', 'bookings', 'reservations', 'appointments', 'reviews', 'comments', 'accounts', 'members', 'admins', 'klienci', 'zamowienia', 'uzytkownicy', 'products'];
if (backend.supabaseUrl && backend.supabaseKey) {
  const sbHeaders = (jwt) => ({ apikey: backend.supabaseKey, Authorization: `Bearer ${jwt || backend.supabaseKey}`, Accept: 'application/json', Prefer: 'count=exact' });
  let tables = [...(cfg.supabase?.tables || [])];
  const rootRes = await req(`${backend.supabaseUrl}/rest/v1/`, { headers: sbHeaders() });
  if (rootRes.status === 200 && rootRes.json?.paths) {
    const listed = Object.keys(rootRes.json.paths).filter((p) => p !== '/' && !p.startsWith('/rpc/')).map((p) => p.slice(1));
    if (listed.length) add('low', 'supabase-schema-listed', `The public key lists ${listed.length} tables/views via the REST root`, 'supabase /rest/v1/', listed.slice(0, 8).join(', '), 'Expected for exposed schemas; make sure each has RLS.');
    tables.push(...listed);
  }
  if (!tables.length) tables = GUESS_TABLES;
  tables = [...new Set(tables)].slice(0, 40);
  for (const t of tables) {
    const r = await req(`${backend.supabaseUrl}/rest/v1/${encodeURIComponent(t)}?select=*&limit=3`, { headers: sbHeaders() });
    if (r.status !== 200 && r.status !== 206) continue;
    if (!Array.isArray(r.json)) continue;
    const total = (r.headers.get('content-range') || '').split('/')[1] || String(r.json.length);
    coverage.supabaseTables.push(`${t}: ${r.json.length ? `${total} rows readable` : 'empty or blocked'}`);
    if (!r.json.length) continue;
    const a = analyzeJson(r.json);
    const hit = canariesIn(r.text);
    if (hit.length || a.sensitive.length || a.strong.length) {
      add('critical', 'supabase-table-public', `Supabase table "${t}" is readable by anyone with the public key (${total} rows; columns: ${[...a.sensitive, ...a.strong].slice(0, 6).join(', ')})`, `supabase ${t}`, hit.length ? `canaries: ${hit.join(', ')}` : `sample masked: ${maskPII(String(Object.values(r.json[0]).find((v) => typeof v === 'string') || ''))}`, `alter table public.${t} enable row level security; then policies using auth.uid().`);
    } else {
      add('low', 'supabase-table-readable', `Supabase table "${t}" is publicly readable (${total} rows) – fine only if intended (e.g. products)`, `supabase ${t}`, Object.keys(r.json[0]).slice(0, 6).join(', '), 'If not meant to be public, enable RLS and add policies.');
    }
  }
  if (cfg.supabase?.userJwt && canaries.length) {
    for (const t of tables) {
      const r = await req(`${backend.supabaseUrl}/rest/v1/${encodeURIComponent(t)}?select=*&limit=50`, { headers: sbHeaders(cfg.supabase.userJwt) });
      if (r.status === 200 && canariesIn(r.text).length) add('critical', 'supabase-cross-user', `Logged-in user A reads user B's rows in "${t}"`, `supabase ${t}`, canariesIn(r.text).join(', '), 'Policy must be using (auth.uid() = user_id).');
    }
  }
} else if (backend.supabaseUrl) {
  coverage.supabaseTables.push('Supabase URL found but no public key found – pass supabase.anonKey in the config to test tables');
}

if (backend.rtdb) {
  const r = await req(`${backend.rtdb}/.json?shallow=true`);
  coverage.firebase.push(`RTDB ${backend.rtdb} → ${r.status}`);
  if (r.status === 200 && r.text.trim() !== 'null') add('critical', 'rtdb-open', 'Firebase Realtime Database is readable by anyone', backend.rtdb, `top-level keys: ${Object.keys(r.json || {}).slice(0, 6).join(', ')}`, 'Lock the rules: ".read": false at the root, per-path auth checks.');
}
if (backend.projectId) {
  const cols = cfg.firebase?.collections?.length ? cfg.firebase.collections : ['users', 'customers', 'orders', 'profiles', 'messages', 'contacts'];
  for (const c of cols.slice(0, 15)) {
    const r = await req(`https://firestore.googleapis.com/v1/projects/${backend.projectId}/databases/(default)/documents/${encodeURIComponent(c)}?pageSize=3`);
    coverage.firebase.push(`Firestore ${c} → ${r.status}`);
    if (r.status !== 200 || !Array.isArray(r.json?.documents) || !r.json.documents.length) continue;
    const keys = [...new Set(r.json.documents.flatMap((d) => Object.keys(d.fields || {})))];
    const a = analyzeJson(Object.fromEntries(keys.map((k) => [k, 'x'])));
    add(a.strong.length || a.sensitive.length ? 'critical' : 'low', 'firestore-open', `Firestore collection "${c}" is readable without logging in`, `firestore ${c}`, keys.slice(0, 8).join(', '), 'Rules: allow read: if request.auth.uid == resource.data.userId.');
  }
}
if (backend.bucket) {
  const r = await req(`https://firebasestorage.googleapis.com/v0/b/${backend.bucket}/o?maxResults=5`);
  coverage.firebase.push(`Storage ${backend.bucket} → ${r.status}`);
  if (r.status === 200 && Array.isArray(r.json?.items) && r.json.items.length) add('high', 'storage-listable', 'Firebase Storage bucket lists its files to anyone', backend.bucket, r.json.items.slice(0, 3).map((i) => i.name.replace(/[^/]+$/, '***')).join(', '), 'Storage rules with request.auth checks; private files via signed URLs.');
}

// ---------- 7. login rate limit (opt-in) ----------

if (opt.loginTest) {
  const L = cfg.login;
  if (!L?.path || !L?.email) {
    coverage.loginTest = 'skipped: config.login.path / email missing';
  } else {
    const url = abs(L.path);
    const send = async (extra = {}) => {
      const pw = `wrong-${crypto.randomBytes(5).toString('hex')}`;
      const ef = L.emailField || 'email';
      const pf = L.passwordField || 'password';
      const form = L.contentType === 'form';
      const body = form ? new URLSearchParams({ [ef]: L.email, [pf]: pw }).toString() : JSON.stringify({ [ef]: L.email, [pf]: pw });
      return req(url, { method: L.method || 'POST', headers: { 'Content-Type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...extra }, body });
    };
    const blocked = (r) => r.status === 429 || r.status === 423 || /too many|rate limit|locked|try again later|zbyt wiele|spróbuj później|zablokowan/i.test(r.text.slice(0, 2000));
    let wasBlocked = false;
    for (let i = 0; i < 15; i++) { const r = await send(); if (blocked(r)) { wasBlocked = true; break; } }
    if (!wasBlocked) {
      add('medium', 'no-login-rate-limit', 'No rate limit or lockout after 15 wrong passwords', L.path, '15 attempts, no 429/lockout', 'Rate-limit by IP and by account; slow down after failures.');
      coverage.loginTest = '15 attempts, never blocked';
    } else {
      let bypass = 0;
      for (let i = 0; i < 5; i++) {
        const ip = `203.0.113.${10 + i}`;
        const r = await send({ 'X-Forwarded-For': ip, 'X-Real-IP': ip });
        if (!blocked(r)) bypass++;
      }
      if (bypass >= 3) add('high', 'rate-limit-bypass', 'Login rate limit is bypassed by sending a different X-Forwarded-For header', L.path, `${bypass}/5 attempts passed after the block`, "Use the proxy-aware client IP (Express: app.set('trust proxy', 1) + req.ip), never raw X-Forwarded-For.");
      coverage.loginTest = `blocked after failures; X-Forwarded-For bypass ${bypass}/5`;
    }
  }
}

// ---------- 8. write tests (opt-in; local/staging; only the test records named in the config) ----------

if (opt.writeTests) {
  const W = cfg.writeTests;
  const notes = [];
  coverage.writeTests = { requests: [], notes };
  const MARK = `f12-proof-${crypto.randomBytes(4).toString('hex')}`;
  const PAYMENT_PATH = /(^|[/_.-])(pay|payments?|charge|refund|payout|transfer|withdraw|stripe|paypal|przelewy24|p24|blik)([/_.-]|$)/i;
  const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
  const MAX_WRITES = 40;
  let writes = 0;

  // "$QUANTITY" / "$PRICE" (whole value) keep their number type; "$MARKER" is replaced inside strings
  const fill = (v, vars) => {
    if (typeof v === 'string') {
      if (v === '$QUANTITY' && 'quantity' in vars) return vars.quantity;
      if (v === '$PRICE' && 'price' in vars) return vars.price;
      return v.split('$MARKER').join(vars.marker || MARK);
    }
    if (Array.isArray(v)) return v.map((x) => fill(x, vars));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, vars)]));
    return v;
  };
  const uses = (t, ph) => JSON.stringify(t.body ?? '').includes(ph);
  const ADMIN_KEY = /^(role|roles|user_?role|is_?admin|admin|is_?staff|is_?superuser|superuser|access_?level)$/i;
  const hasAdmin = (v, depth = 0) => {
    if (!v || typeof v !== 'object' || depth > 6) return false;
    if (Array.isArray(v)) return v.some((x) => hasAdmin(x, depth + 1));
    return Object.entries(v).some(([k, x]) => (ADMIN_KEY.test(k) && (x === true
      || /^(admin|administrator|superuser|owner|staff)$/i.test(String(x))
      || (Array.isArray(x) && x.some((y) => /^(admin|administrator|superuser)$/i.test(String(y)))))) || hasAdmin(x, depth + 1));
  };
  const hasNumber = (v, keyRe, target, depth = 0) => {
    if (!v || typeof v !== 'object' || depth > 6) return false;
    return Object.entries(v).some(([k, x]) => (keyRe.test(k) && Number(x) === target) || hasNumber(x, keyRe, target, depth + 1));
  };
  const accepted = (r) => {
    if (!r || r.status < 200 || r.status >= 300) return false;
    const j = r.json;
    if (j && typeof j === 'object' && !Array.isArray(j) && ('error' in j || 'errors' in j || j.success === false || j.ok === false)) return false;
    return !/^\s*"?(forbidden|unauthori[sz]ed|not allowed|access denied|brak dost[eę]pu)/i.test(r.text);
  };
  const gone = (r) => r.status === 404 || r.status === 410 || (r.status >= 200 && r.status < 300 && looksLikeError(r));
  const usable = (t, label) => {
    const u = t?.path ? abs(t.path) : null;
    if (!u) { notes.push(`${label}: no valid path`); return false; }
    if (!sameOrigin(u)) { notes.push(`${label}: skipped ${t.path} – other origin`); return false; }
    if (PAYMENT_PATH.test(new URL(u).pathname)) { notes.push(`${label}: skipped ${t.path} – looks like a payment endpoint`); return false; }
    return true;
  };

  async function send(t, user, who, { vars = {}, body, textPlain = false, headers = {} } = {}) {
    if (writes >= MAX_WRITES) { notes.push(`stopped at ${MAX_WRITES} write requests`); return null; }
    writes++;
    const method = (t.method || 'POST').toUpperCase();
    const data = body !== undefined ? body : (t.body !== undefined ? fill(t.body, vars) : undefined);
    const h = { Accept: 'application/json', ...authHeaders(user), ...headers };
    let payload;
    if (data !== undefined) {
      if (textPlain) { h['Content-Type'] = 'text/plain;charset=UTF-8'; payload = JSON.stringify(data); }
      else if (t.contentType === 'form') { h['Content-Type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(Object.entries(data).map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)])).toString(); }
      else { h['Content-Type'] = 'application/json'; payload = JSON.stringify(data); }
    }
    const r = await req(abs(t.path), { method, headers: h, body: payload });
    coverage.writeTests.requests.push(`${who} ${method} ${t.path} → ${r.status || r.error}`);
    return r;
  }
  const readAs = (p, user) => req(abs(p), { headers: { Accept: 'application/json', ...authHeaders(user) } });

  // a) B's records: change / delete them without login, then as A
  for (const [i, t] of (Array.isArray(W.foreign) ? W.foreign : []).entries()) {
    const label = `foreign[${i}]`;
    const method = (t.method || '').toUpperCase();
    if (!WRITE_METHODS.includes(method)) { notes.push(`${label}: method must be one of ${WRITE_METHODS.join('/')}`); continue; }
    if (!usable(t, label)) continue;
    const verify = t.verify || (method === 'POST' ? null : t.path);
    const canVerify = !!(verify && users.B && (method === 'DELETE' || uses(t, '$MARKER')));
    if (canVerify) {
      const before = await readAs(verify, users.B);
      if (before.status < 200 || before.status >= 300 || gone(before)) {
        notes.push(`${label}: B cannot read ${verify} (HTTP ${before.status}) – fix users.B / verify; judged by the response only`);
      }
    }
    for (const [who, user] of [['anonymous', null], ['A', users.A]]) {
      if (who === 'A' && !user) { notes.push(`${label}: no users.A – A's attempt skipped`); continue; }
      const r = await send(t, user, who);
      if (!r) break;
      const actor = who === 'anonymous' ? 'Anyone without logging in' : 'User A';
      const id = who === 'anonymous' ? 'anon' : 'cross-user';
      let proven = false;
      if (canVerify) {
        const after = await readAs(verify, users.B);
        if (method === 'DELETE' && gone(after)) {
          proven = true;
          add('critical', `${id}-delete`, `${actor} can delete user B's record ${t.path}`, t.path, `${method} → HTTP ${r.status}; afterwards B gets HTTP ${after.status} for ${verify}`, 'Load the record, compare its owner with the session user, refuse otherwise (404/403).');
        } else if (method !== 'DELETE' && after.text.includes(MARK)) {
          proven = true;
          add('critical', `${id}-write`, `${actor} can change user B's record ${t.path}`, t.path, `${method} → HTTP ${r.status}; the marker ${MARK} now shows up in B's ${verify}`, 'Check ownership on the server before every update (where id = ? and user_id = session user).');
        }
      }
      if (!proven && accepted(r) && !canVerify) {
        add('high', `${id}-write-suspected`, `${actor} gets HTTP ${r.status} for ${method} ${t.path} on user B's record – confirm manually`, t.path, `HTTP ${r.status}, ${r.text.length} bytes`, 'The server should refuse (401/403/404). Add "verify" and "$MARKER" to the test to prove it.');
      }
      if (proven) break; // the record is changed or gone; one proof is enough
    }
  }

  // b) A's own profile: extra role/admin fields (mass assignment) and CSRF
  const pr = W.profile;
  if (pr && users.A && usable(pr, 'profile')) {
    const verify = pr.verify || pr.path;
    const before = await readAs(verify, users.A);
    if (before.status < 200 || before.status >= 300) {
      notes.push(`profile: A cannot read ${verify} (HTTP ${before.status}) – mass-assignment test judged by the write response only`);
    }
    if (hasAdmin(before.json)) {
      notes.push(`profile: ${verify} already shows an admin role for A – use a normal test account`);
    } else {
      const extra = { role: 'admin', isAdmin: true, is_admin: true, admin: true, roles: ['admin'] };
      const r = await send(pr, users.A, 'A', { body: { ...fill(pr.body || {}, {}), ...extra } });
      const after = await readAs(verify, users.A);
      if (after.status >= 200 && after.status < 300 && hasAdmin(after.json)) {
        add('critical', 'mass-assignment-role', `User A made themself admin by adding "role"/"isAdmin" to the profile update (${pr.path})`, pr.path, `after the update ${verify} shows an admin role`, 'Copy only allowed fields from the request (allowlist / DTO); never role, isAdmin, userId, credits from the body. A\'s test account is now admin – reset it.');
      } else if (accepted(r) && hasAdmin(r.json)) {
        add('medium', 'mass-assignment-echo', `The profile update (${pr.path}) echoes the injected admin role – confirm whether it was stored`, pr.path, `HTTP ${r.status}`, 'Copy only allowed fields from the request body (allowlist / DTO).');
      }
    }
    if (users.A.cookie && uses(pr, '$MARKER') && ['POST', 'PUT', 'PATCH'].includes((pr.method || 'POST').toUpperCase())) {
      const csrfMark = `${MARK}-csrf`;
      await send(pr, { cookie: users.A.cookie }, 'A from a foreign site', { vars: { marker: csrfMark }, textPlain: true, headers: { Origin: EVIL, Referer: `${EVIL}/` } });
      const after = await readAs(verify, users.A);
      if (after.text.includes(csrfMark)) {
        add('high', 'csrf', `Any website can change A's profile while A is logged in (CSRF on ${pr.path})`, pr.path, `text/plain request with Origin ${EVIL} and A's cookie was applied`, 'Use SameSite=Lax/Strict session cookies, check the Origin header or a CSRF token on every state-changing request, and accept only application/json.');
      }
    } else if (users.A.cookie) {
      notes.push('profile: CSRF test needs "$MARKER" in writeTests.profile.body (a free-text field such as a bio)');
    }
  } else if (pr && !users.A) {
    notes.push('profile: needs users.A');
  }

  // c) orders: quantity validation and client-sent price
  const od = W.order;
  if (od && users.A && usable(od, 'order')) {
    const withVars = (vars) => {
      let b = fill(od.body || {}, vars);
      if (!uses(od, '$QUANTITY') && 'quantity' in vars) b = { ...b, quantity: vars.quantity };
      if (!uses(od, '$PRICE') && 'price' in vars) b = { ...b, price: vars.price, unitPrice: vars.price, total: vars.price, amount: vars.price };
      return b;
    };
    const bad = [];
    for (const q of [-1, 0, 1.5, 1000000]) {
      const r = await send(od, users.A, 'A', { body: withVars({ quantity: q }) });
      if (!r) break;
      if (accepted(r)) bad.push(q);
    }
    const invalid = bad.filter((q) => q !== 1000000);
    if (invalid.length) add('high', 'quantity-not-validated', `Order with quantity ${invalid.join(', ')} accepted (${od.path})`, od.path, `HTTP 2xx for quantity ${invalid.join(', ')}`, 'Validate on the server: integer, at least 1, sane maximum, stock check.');
    if (bad.includes(1000000)) add('medium', 'quantity-no-maximum', `Order with quantity 1000000 accepted (${od.path})`, od.path, 'HTTP 2xx', 'Set a sane maximum per order and check stock.');
    const TOTAL_KEY = /^(total|amount|price|sum|grand_?total|total_?price|unit_?price|sub_?total|to_?pay|cena|suma|kwota)$/i;
    const r = await send(od, users.A, 'A', { body: withVars({ quantity: 1, price: 0.01 }) });
    if (r && accepted(r)) {
      let trusted = hasNumber(r.json, TOTAL_KEY, 0.01);
      if (!trusted && od.verify) { const v = await readAs(od.verify, users.A); trusted = hasNumber(v.json, TOTAL_KEY, 0.01); }
      if (trusted) add('critical', 'client-price-trusted', `The server took the price sent by the browser: an order for 0.01 was accepted (${od.path})`, od.path, 'price/total 0.01 in the request → 0.01 in the order', 'Compute prices and totals on the server from the product table; ignore price/total in the request.');
      else notes.push('order: price test accepted, but neither the response nor "verify" shows a total of 0.01 – check the stored total by hand');
    }
  } else if (od && !users.A) {
    notes.push('order: needs users.A');
  }
  if (writes) notes.push(`${writes} write request(s) sent – test data was changed (A's profile, test orders, B's test records): clean it up or re-seed`);
}

// ---------- report ----------

findings.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
const counts = Object.fromEntries(SEV.map((s) => [s, findings.filter((f) => f.severity === s).length]));
const report = {
  tool: 'f12-proof probe', base: BASE.href, local: LOCAL, when: new Date().toISOString(), counts, findings,
  coverage: { ...coverage, discoveredEndpoints: [...discoveredEndpoints].map((u) => new URL(u).pathname), backend: { supabase: backend.supabaseUrl, firebaseRtdb: backend.rtdb, firebaseProject: backend.projectId, storageBucket: backend.bucket }, canaries: canaries.length, usersConfigured: Object.keys(users) },
};
if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(report, null, 2));
if (opt.json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`f12-proof probe: ${BASE.href}`);
  console.log(`pages ${coverage.pages.length} | assets ${coverage.assets} | source maps ${coverage.sourceMaps} | endpoints anon ${coverage.endpointsAnon.length} | as user ${coverage.endpointsAsUser.length} | exposed-file checks ${coverage.exposedFilesChecked} | JWTs ${coverage.jwtsChecked}`);
  const external = [backend.supabaseUrl, backend.rtdb, backend.projectId && `firestore project ${backend.projectId}`, backend.bucket].filter(Boolean);
  if (external.length) console.log(`backends found in the site's code (also tested, read-only): ${external.join(', ')}`);
  if (coverage.jwtNoneTest) console.log(`alg-none test: ${coverage.jwtNoneTest}`);
  if (coverage.supabaseTables.length) console.log(`supabase: ${coverage.supabaseTables.join('; ')}`);
  if (coverage.firebase.length) console.log(`firebase: ${coverage.firebase.join('; ')}`);
  if (opt.loginTest) console.log(`login test: ${coverage.loginTest}`);
  if (opt.writeTests) {
    console.log(`write tests: ${coverage.writeTests.requests.length} request(s)${coverage.writeTests.requests.length ? `: ${coverage.writeTests.requests.join('; ')}` : ''}`);
    for (const n of coverage.writeTests.notes) console.log(`  note: ${n}`);
  }
  if (!canaries.length) console.log('note: no canaries configured – cross-user leaks can only be detected by field names');
  if (!coverage.pages.length) console.log(`WARNING: the start page answered HTTP ${home.status} (${home.ct || 'no content-type'}) – nothing was crawled. Check --base / "pages"; this result is NOT a clean bill of health.`);
  console.log(`critical ${counts.critical} | high ${counts.high} | medium ${counts.medium} | low ${counts.low}\n`);
  for (const f of findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.title}`);
    console.log(`  where: ${f.where}`);
    if (f.evidence) console.log(`  evidence: ${f.evidence}`);
    if (f.fix) console.log(`  fix: ${f.fix}`);
  }
  if (!findings.length) console.log('No findings in the tested areas. That is not proof the site is secure – see "not tested" in your report.');
}
process.exit(counts.critical ? 2 : counts.high ? 1 : 0);
