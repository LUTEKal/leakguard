#!/usr/bin/env node
// leakguard browser check: what a user's browser really receives (F12 → Network / Application).
// Live mode drives the installed Chrome / Edge / Chromium (headless, temporary profile) over the DevTools
// protocol – no npm packages. HAR mode reads a file the user exported from DevTools (Network → Export HAR).
// Exit code: 2 = critical findings, 1 = high, 0 = nothing above medium, 3 = could not run.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import {
  findSecrets, analyzeJson, realLookingEmails, maskSecret, maskPII, isLocalHost, isSafePath,
} from './lib/patterns.mjs';

const HELP = `leakguard browser check – what a logged-in user's browser receives

  node browser-check.mjs --base <url> [options]     live: headless Chrome/Edge clicks through the site
  node browser-check.mjs --har <file> [options]     offline: a HAR exported from DevTools

  --config <file>     probe.json (canaries, users.A, pages, "browser" section – see references/leak-test.md)
  --as A|anon         live mode: log in as user A (default when users.A or browser.login is set) or not
  --out <file>        write the JSON report
  --json              print the JSON report instead of text
  --confirm-owner     required for hosts other than localhost / *.test / private IPs. Use it only after
                      the user confirmed in chat that they own the host.
  --max-pages <n>     pages to open (default 12)
  --browser <path>    browser executable (default: Chrome, Edge, Chromium or Brave if installed;
                      or set LEAKGUARD_BROWSER)

Live mode only opens pages (links that may change state, such as /logout or /delete, are skipped) and
submits the login form from the config. Nothing else is clicked.`;

// ---------- args / config ----------

const argv = process.argv.slice(2);
const opt = { base: null, har: null, config: null, as: null, out: null, json: false, confirmOwner: false, maxPages: 12, browser: null };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  else if (a === '--base') opt.base = argv[++i];
  else if (a === '--har') opt.har = argv[++i];
  else if (a === '--config') opt.config = argv[++i];
  else if (a === '--as') opt.as = String(argv[++i] || '').toLowerCase().startsWith('anon') ? 'anon' : 'A';
  else if (a === '--out') opt.out = argv[++i];
  else if (a === '--json') opt.json = true;
  else if (a === '--confirm-owner') opt.confirmOwner = true;
  else if (a === '--max-pages') opt.maxPages = Number(argv[++i]) || opt.maxPages;
  else if (a === '--browser') opt.browser = argv[++i];
}
function fail(msg) { console.error(`leakguard browser check: ${msg}`); process.exit(3); }

let cfg = {};
if (opt.config) {
  try { cfg = JSON.parse(fs.readFileSync(opt.config, 'utf8')); } catch (e) { fail(`Cannot read config ${opt.config}: ${e.message}`); }
}
const B = cfg.browser || {};
const users = cfg.users || {};
const canaries = (cfg.canaries || []).filter((c) => typeof c === 'string' && c.trim().length >= 4);
const canariesIn = (text) => {
  if (!text || !canaries.length) return [];
  const t = String(text).toLowerCase();
  return canaries.filter((c) => t.includes(c.toLowerCase()));
};

// ---------- findings ----------

const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const findings = [];
const seen = new Set();
function add(severity, id, title, where, evidence, fix) {
  const k = `${id}|${where}`;
  if (seen.has(k)) return;
  seen.add(k);
  findings.push({ severity, id, title, where, evidence, fix });
}
const coverage = { mode: opt.har ? 'har' : 'live', pages: [], responses: 0, bodies: 0, storageKeys: [], cookies: [], thirdPartyHosts: [], webSocketFrames: 0, notes: [] };

// ---------- analysis (shared by live and HAR mode) ----------

const BACKEND_HOST = /(\.supabase\.(co|in)|firebaseio\.com|firebasedatabase\.app|googleapis\.com|firebaseapp\.com|cloudfunctions\.net|\.run\.app)$/i;
const TOKEN_PARAM = /^(token|access_?token|id_?token|refresh_?token|auth|authorization|session|session_?id|sid|jwt|password|pass|passwd|secret|api_?key|apikey|key)$/i;
const JWT = /eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*/;
const VERBOSE_ERROR = /(Traceback \(most recent call last\)|(?:\n|\\n)\s*at [\w$.<>[\] ]+ \([^)]*:\d+:\d+\)|SQLSTATE\[|PrismaClient\w*Error|\bER_[A-Z_]{4,}\b|syntax error at or near|ORA-\d{5}|SequelizeDatabaseError|MongoServerError|Fatal error: Uncaught|Warning: .* on line \d+)/;
const SESSION_COOKIE = /(sess|token|auth|jwt|sid|login|remember)/i;
const SDK_STORAGE = /^(sb-[a-z0-9]+-auth-token|firebase:authUser:.*|supabase\.auth\.token|amplify-.*|CognitoIdentityServiceProvider\..*)$/i;

const short = (u) => { try { const x = new URL(u); return x.origin === ORIGIN ? x.pathname + x.search : `${x.host}${x.pathname}`; } catch { return String(u).slice(0, 120); } };
const parseJson = (text, mime) => {
  if (!text || !(/json/i.test(mime || '') || /^\s*[[{]/.test(text.slice(0, 2)))) return undefined;
  try { return JSON.parse(text); } catch { return undefined; }
};
const who = () => (AS === 'anon' ? 'Anyone without logging in' : 'User A');

function analyzeBody(url, mime, text, kind) {
  if (!text) return;
  const where = kind === 'ws' ? `websocket ${short(url)}` : short(url);
  const hit = canariesIn(text);
  if (hit.length) {
    add('critical', 'browser-canary', `${who()} receives user B's data in the browser (${where})`, where, hit.join(', '),
      'Filter by the session user on the server; send only the caller\'s own records and only the fields the screen shows.');
  }
  for (const s of findSecrets(text)) {
    if (s.kind === 'secret' && !s.local) add('critical', `browser-${s.id}`, `${s.label} is sent to the browser (${where})`, where, maskSecret(s.value), 'Keep the key on the server; rotate it now.');
  }
  const json = parseJson(text, mime);
  if (json !== undefined) {
    const a = analyzeJson(json);
    if (a.sensitive.length) {
      if (AS === 'anon') add('critical', 'browser-anon-sensitive', `Anyone without logging in receives ${a.sensitive.join(', ')} (${where})`, where, a.sensitive.join(', '), 'Require a session; never send password hashes, tokens or secrets; select display fields only.');
      else add('medium', 'browser-over-fetching', `The browser receives ${a.sensitive.join(', ')} (${where})`, where, a.sensitive.join(', '), 'Never send password hashes, tokens or internal secrets to the browser; select display fields only.');
    }
    if (a.records >= 2 && !hit.length) {
      if (AS === 'anon') add('high', 'browser-anon-pii-list', `Anyone without logging in receives personal data of ${a.records} records (${where})`, where, a.strong.slice(0, 5).join(', '), 'Require a session and return only the caller\'s own records.');
      else add('medium', 'browser-pii-list', `User A's browser receives personal data of ${a.records} records (${where}) – check A may see all of them`, where, a.strong.slice(0, 5).join(', '), 'Return only records the user may see; mask other people\'s emails and phones.');
    }
  } else if (kind !== 'ws' && /html/i.test(mime || '')) {
    const emails = realLookingEmails(text);
    if (emails.length >= 3 && !hit.length) add('medium', 'browser-emails-in-page', `${emails.length} email addresses in the rendered page (${where})`, where, emails.slice(0, 3).map(maskPII).join(', '), 'Show other people\'s contact data only to those who may see it.');
  }
  const err = text.match(VERBOSE_ERROR);
  if (err) add('medium', 'verbose-error', `A response shows internal error details (${where})`, where, err[0].trim().slice(0, 80), 'Log details on the server; send a generic message and an error ID to the browser.');
}

function analyzeRequestUrl(url, method) {
  let u;
  try { u = new URL(url); } catch { return; }
  if (!/^(https?|wss?):$/.test(u.protocol)) return;
  const first = u.origin === ORIGIN || u.origin === ORIGIN.replace(/^http/, 'ws');
  if (!first && !coverage.thirdPartyHosts.includes(u.host)) coverage.thirdPartyHosts.push(u.host);
  const params = [...u.searchParams.entries()];
  if (first) {
    if (method === 'Document') {
      const p = params.find(([k, v]) => TOKEN_PARAM.test(k) && v.length >= 16 && !/^key$/i.test(k));
      if (p) add('medium', 'token-in-page-url', `A page URL carries ${p[0]}= (leaks via Referer, history and logs)`, short(url).split('?')[0], `${p[0]}=${maskSecret(p[1])}`, 'Send tokens in a POST body or a cookie, not in the page URL; set Referrer-Policy: strict-origin-when-cross-origin.');
    }
    return;
  }
  if (BACKEND_HOST.test(u.hostname)) return; // the app's own backend (Supabase/Firebase) – keys there are expected
  const tok = params.find(([k, v]) => (TOKEN_PARAM.test(k) && v.length >= 16) || JWT.test(v));
  if (tok) add('high', 'token-to-third-party', `A token is sent to the third party ${u.host} in the URL (${tok[0]}=)`, u.host, `${tok[0]}=${maskSecret(tok[1])}`, 'Never put session tokens or keys in third-party URLs (analytics, pixels, embeds).');
  const decoded = decodeURIComponent(u.search + u.hash).replace(/\+/g, ' ');
  const emails = realLookingEmails(decoded);
  const canary = canariesIn(decoded);
  if (emails.length || canary.length) add('medium', 'pii-to-third-party', `Personal data is sent to the third party ${u.host} in the URL`, u.host, canary.length ? `canaries: ${canary.join(', ')}` : emails.slice(0, 2).map(maskPII).join(', '), 'Don\'t send emails, names or phones to analytics/ads in URLs; this also needs consent under GDPR.');
}

function analyzeStorage(kind, page, data) {
  for (const [k, raw] of Object.entries(data || {})) {
    const v = String(raw ?? '');
    if (!coverage.storageKeys.includes(`${kind}:${k}`)) coverage.storageKeys.push(`${kind}:${k}`);
    const where = `${kind} "${k}"`;
    const hit = canariesIn(v);
    if (hit.length) add('critical', 'browser-canary', `User B's data is stored in this browser (${where})`, where, hit.join(', '), 'Store only the current user\'s data; never lists of other customers.');
    for (const s of findSecrets(v)) if (s.kind === 'secret' && !s.local) add('critical', `browser-${s.id}`, `${s.label} is stored in ${where}`, where, maskSecret(s.value), 'Keep the key on the server; rotate it now.');
    const tokenish = JWT.test(v) || (/(token|jwt|auth|session|access|refresh)/i.test(k) && v.length >= 24 && !/\s/.test(v));
    if (tokenish) {
      if (SDK_STORAGE.test(k)) add('low', 'sdk-token-in-web-storage', `The auth SDK keeps the session in ${where} (any injected script can read it)`, where, `${v.length} chars`, 'Default of Supabase/Firebase/Amplify: keep a strict CSP; for higher risk use cookie sessions (@supabase/ssr).');
      else add('medium', 'token-in-web-storage', `Session token in ${where} – any injected script can steal it`, where, `${v.length} chars`, 'Prefer an HttpOnly; Secure; SameSite cookie; keep tokens short-lived and use a strict CSP.');
    }
    const json = parseJson(v, '');
    const a = json !== undefined ? analyzeJson(json) : null;
    if (a?.sensitive.length) add('medium', 'sensitive-in-web-storage', `${where} holds ${a.sensitive.join(', ')}`, where, a.sensitive.join(', '), 'Do not store hashes, secrets or full profiles in web storage.');
    if (a && a.records >= 2 && !hit.length) add('low', 'pii-in-web-storage', `${where} keeps personal data of ${a.records} records (stays on shared computers after logout)`, where, a.strong.slice(0, 4).join(', '), 'Keep personal data in memory or clear it on logout.');
  }
}

function analyzeCookies(cookies, https) {
  for (const c of cookies) {
    if (!coverage.cookies.includes(c.name)) coverage.cookies.push(c.name);
    if (!SESSION_COOKIE.test(c.name)) continue;
    const missing = [];
    if (!c.httpOnly) missing.push('HttpOnly');
    if (https && !c.secure) missing.push('Secure');
    if (!c.sameSite || /^none$/i.test(c.sameSite) && !c.secure) missing.push('SameSite');
    if (missing.length) add('medium', 'browser-cookie-flags', `Session cookie ${c.name} without ${missing.join(', ')}${!c.httpOnly ? ' – readable by any script (document.cookie)' : ''}`, `cookie ${c.name}`, c.name, 'Set-Cookie with HttpOnly; Secure; SameSite=Lax.');
  }
}

// ---------- HAR mode ----------

let ORIGIN = null;
let AS = 'A';

if (opt.har) {
  let har;
  try { har = JSON.parse(fs.readFileSync(opt.har, 'utf8')); } catch (e) { fail(`Cannot read HAR ${opt.har}: ${e.message}`); }
  const entries = har?.log?.entries;
  if (!Array.isArray(entries) || !entries.length) fail('The HAR file has no entries. In DevTools → Network, reload the page, then "Export HAR".');
  AS = opt.as || 'A';
  const doc = entries.find((e) => e._resourceType === 'document' || /html/.test(e.response?.content?.mimeType || ''));
  try { ORIGIN = new URL(opt.base || cfg.base || (doc || entries[0]).request.url).origin; } catch { fail('Cannot tell the site\'s origin – pass --base.'); }
  const cookies = [];
  for (const e of entries) {
    const url = e.request?.url || '';
    const type = e._resourceType || '';
    let origin = '';
    try { origin = new URL(url).origin; } catch { continue; }
    analyzeRequestUrl(url, type === 'document' ? 'Document' : e.request?.method);
    coverage.responses++;
    if (type === 'document' && origin === ORIGIN && !coverage.pages.includes(short(url))) coverage.pages.push(short(url));
    const c = e.response?.content || {};
    const mime = c.mimeType || '';
    if (typeof c.text === 'string' && !/(javascript|css|image|font|video|audio|wasm|octet-stream)/i.test(mime) && !/^(script|stylesheet|image|font|media)$/.test(type)) {
      const text = c.encoding === 'base64' ? Buffer.from(c.text, 'base64').toString('utf8') : c.text;
      coverage.bodies++;
      analyzeBody(url, mime, text.slice(0, 8 * 1024 * 1024), 'http');
    }
    for (const m of e._webSocketMessages || []) {
      if (m.type !== 'receive' || typeof m.data !== 'string') continue;
      coverage.webSocketFrames++;
      analyzeBody(url, 'application/json', m.data, 'ws');
    }
    let host = '';
    try { host = new URL(url).host; } catch { /* ignore */ }
    for (const ck of e.response?.cookies || []) {
      if (host && host !== new URL(ORIGIN).host) continue;
      const i = cookies.findIndex((x) => x.name === ck.name);
      const rec = { name: ck.name, httpOnly: !!ck.httpOnly, secure: !!ck.secure, sameSite: ck.sameSite || null };
      if (i >= 0) cookies[i] = rec; else cookies.push(rec);
    }
  }
  analyzeCookies(cookies, ORIGIN.startsWith('https:'));
  coverage.notes.push('HAR files contain no localStorage/sessionStorage – check them in DevTools → Application, or use live mode.');
  if (!entries.some((e) => typeof e.response?.content?.text === 'string')) coverage.notes.push('The HAR has no response bodies – export it again from the Network tab (with content).');
  report();
}

// ---------- live mode: minimal DevTools-protocol client over a pipe ----------

class Cdp {
  constructor(proc) {
    this.w = proc.stdio[3];
    this.n = 0;
    this.pending = new Map();
    this.listeners = new Set();
    this.closed = false;
    this.w.on('error', () => { /* browser gone: handled by the exit listener below */ });
    proc.on('exit', (code) => {
      this.closed = true;
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error(`${p.method}: browser exited${code != null ? ` (code ${code})` : ''}`)); }
      this.pending.clear();
    });
    const dec = new StringDecoder('utf8');
    let buf = '';
    proc.stdio[4].on('data', (d) => {
      buf += dec.write(d);
      let i;
      while ((i = buf.indexOf('\0')) >= 0) {
        const raw = buf.slice(0, i);
        buf = buf.slice(i + 1);
        let m;
        try { m = JSON.parse(raw); } catch { continue; }
        if (m.id && this.pending.has(m.id)) {
          const p = this.pending.get(m.id);
          this.pending.delete(m.id);
          clearTimeout(p.timer);
          if (m.error) p.reject(new Error(`${p.method}: ${m.error.message}`)); else p.resolve(m.result);
        } else if (m.method) {
          for (const l of this.listeners) l(m);
        }
      }
    });
  }
  send(method, params = {}, sessionId, timeout = 30000) {
    const id = ++this.n;
    return new Promise((resolve, reject) => {
      if (this.closed || this.w.destroyed) { reject(new Error(`${method}: browser connection closed`)); return; }
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`${method}: timeout`)); }, timeout);
      this.pending.set(id, { resolve, reject, timer, method });
      this.w.write(`${JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params })}\0`);
    });
  }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
}

function findBrowser() {
  const explicit = opt.browser || process.env.LEAKGUARD_BROWSER;
  if (explicit) return fs.existsSync(explicit) ? explicit : null;
  const c = [];
  if (process.platform === 'win32') {
    for (const b of [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA].filter(Boolean)) {
      c.push(path.join(b, 'Google', 'Chrome', 'Application', 'chrome.exe'), path.join(b, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(b, 'Chromium', 'Application', 'chrome.exe'), path.join(b, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'));
    }
  } else if (process.platform === 'darwin') {
    c.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium', '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser');
  } else {
    for (const dir of (process.env.PATH || '').split(':').filter(Boolean)) {
      for (const n of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'microsoft-edge-stable', 'brave-browser']) c.push(path.join(dir, n));
    }
  }
  return c.find((p) => { try { return fs.statSync(p).isFile(); } catch { return false; } }) || null;
}

const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

const baseRaw = opt.base || cfg.base;
if (!baseRaw) fail('Missing --base <url> (or --har <file>).');
let BASE;
try { BASE = new URL(baseRaw); } catch { fail(`Invalid URL: ${baseRaw}`); }
if (!/^https?:$/.test(BASE.protocol)) fail('Only http(s) URLs.');
ORIGIN = BASE.origin;
if (!isLocalHost(BASE.hostname) && !opt.confirmOwner) {
  fail(`${BASE.hostname} is not a local/test host. Ask the user to confirm in chat that they own it, then rerun with --confirm-owner.`);
}
const A = users.A || {};
AS = opt.as || (A.cookie || A.bearer || B.login || B.localStorage ? 'A' : 'anon');
const exe = findBrowser();
if (!exe) fail('No Chrome, Edge, Chromium or Brave found. Install one, pass --browser <path>, or export a HAR from DevTools and use --har.');

let proc = null;
let profile = null;
let cdp = null;
let exited = true;
let stderrTail = '';

function start() {
  profile = fs.mkdtempSync(path.join(os.tmpdir(), 'leakguard-browser-'));
  const flags = ['--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--disable-background-networking', '--disable-sync', '--disable-component-update', '--disable-default-apps',
    '--mute-audio', '--password-store=basic', '--use-mock-keychain', '--disable-features=Translate,MediaRouter,OptimizationHints', 'about:blank'];
  if (process.platform === 'linux' && (process.env.CI || process.getuid?.() === 0)) flags.unshift('--no-sandbox'); // CI containers
  const p = spawn(exe, flags, { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], windowsHide: true });
  proc = p;
  exited = false;
  p.stderr.on('data', (d) => { stderrTail = (stderrTail + d).slice(-1500); });
  p.on('exit', () => { if (proc === p) exited = true; });
  p.on('error', (e) => { stderrTail += e.message; if (proc === p) exited = true; });
  cdp = new Cdp(p);
}

async function shutdown() {
  if (!proc) return;
  if (!exited) { try { await cdp.send('Browser.close', {}, undefined, 3000); } catch { /* ignore */ } }
  for (let i = 0; i < 20 && !exited; i++) await sleep(100);
  if (!exited) { try { proc.kill(); } catch { /* ignore */ } await sleep(300); }
  try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* temp folder */ }
  proc = null;
}

// The first start of a browser on a fresh machine (a new CI runner, a first run after an update)
// can be slow: wait up to 45 s, then try once more with a new profile.
async function connect() {
  for (let attempt = 1; ; attempt++) {
    start();
    try {
      const v = await cdp.send('Browser.getVersion', {}, undefined, attempt === 1 ? 45000 : 60000);
      coverage.browser = v.product;
      return;
    } catch (e) {
      await shutdown();
      if (attempt >= 2) throw new Error(`${e.message} (after ${attempt} attempts)`);
    }
  }
}

try {
  await connect();
  await run();
} catch (e) {
  await shutdown();
  fail(`${e.message}${stderrTail ? `\nbrowser said: ${stderrTail.trim().split('\n').slice(-3).join(' | ')}` : ''}`);
}
await shutdown();
report();

async function run() {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const S = (m, p = {}, t) => cdp.send(m, p, sessionId, t);

  const inflight = new Set();
  const meta = new Map();
  const bodyJobs = [];
  const wsUrls = new Map();
  let loadWaiter = null;
  const WANT = /^(XHR|Fetch|Document|EventSource|Other)$/;
  cdp.on((m) => {
    if (m.sessionId !== sessionId) return;
    const p = m.params || {};
    switch (m.method) {
      case 'Network.requestWillBeSent':
        inflight.add(p.requestId);
        analyzeRequestUrl(p.request.url, p.type === 'Document' ? 'Document' : p.request.method);
        break;
      case 'Network.responseReceived':
        coverage.responses++;
        meta.set(p.requestId, { url: p.response.url, mime: p.response.mimeType, type: p.type, status: p.response.status });
        break;
      case 'Network.loadingFinished': {
        inflight.delete(p.requestId);
        const r = meta.get(p.requestId);
        if (r && WANT.test(r.type || '') && !(r.type === 'Other' && !/json/.test(r.mime || ''))) {
          bodyJobs.push(S('Network.getResponseBody', { requestId: p.requestId }, 15000).then((b) => {
            const text = b.base64Encoded ? Buffer.from(b.body, 'base64').toString('utf8') : b.body;
            coverage.bodies++;
            analyzeBody(r.url, r.mime, text.slice(0, 8 * 1024 * 1024), 'http');
          }).catch(() => { /* body gone (redirect, cache) */ }));
        }
        break;
      }
      case 'Network.loadingFailed': inflight.delete(p.requestId); break;
      case 'Network.webSocketCreated': wsUrls.set(p.requestId, p.url); analyzeRequestUrl(p.url, 'GET'); break;
      case 'Network.webSocketFrameReceived':
        coverage.webSocketFrames++;
        analyzeBody(wsUrls.get(p.requestId) || 'websocket', 'application/json', p.response?.payloadData || '', 'ws');
        break;
      case 'Page.loadEventFired': if (loadWaiter) loadWaiter(); break;
      case 'Fetch.requestPaused': {
        const headers = Object.entries(p.request.headers || {}).filter(([k]) => k.toLowerCase() !== 'authorization').map(([name, value]) => ({ name, value }));
        headers.push({ name: 'Authorization', value: `Bearer ${A.bearer}` });
        S('Fetch.continueRequest', { requestId: p.requestId, headers }).catch(() => {});
        break;
      }
      default:
    }
  });

  await S('Network.enable', { maxTotalBufferSize: 200 * 1024 * 1024, maxResourceBufferSize: 20 * 1024 * 1024 });
  await S('Page.enable');
  const evaluate = async (expression, timeout = 15000) => {
    const r = await S('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, timeout);
    return r.result?.value;
  };
  const settle = async (max = 8000) => {
    const end = Date.now() + max;
    let quiet = Date.now();
    while (Date.now() < end) {
      await sleep(100);
      if (inflight.size) quiet = Date.now();
      else if (Date.now() - quiet > 700) return;
    }
  };
  const go = async (url) => {
    const loaded = new Promise((r) => { loadWaiter = r; setTimeout(r, 20000); });
    const nav = await S('Page.navigate', { url }, 30000);
    if (nav.errorText) return nav.errorText;
    await loaded;
    await settle();
    return null;
  };

  // --- become user A ---
  if (AS === 'A') {
    if (A.cookie) {
      const cookies = String(A.cookie).split(';').map((s) => s.trim()).filter((s) => s.includes('='))
        .map((s) => ({ name: s.slice(0, s.indexOf('=')).trim(), value: s.slice(s.indexOf('=') + 1).trim(), url: ORIGIN }));
      if (cookies.length) await S('Network.setCookies', { cookies });
    }
    if (B.localStorage && typeof B.localStorage === 'object') {
      const data = Object.fromEntries(Object.entries(B.localStorage).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]));
      await S('Page.addScriptToEvaluateOnNewDocument', { source: `if (location.origin === ${JSON.stringify(ORIGIN)}) { const d = ${JSON.stringify(data)}; for (const k in d) if (localStorage.getItem(k) === null) localStorage.setItem(k, d[k]); }` });
    }
    if (A.bearer && !B.login && !B.localStorage) {
      await S('Fetch.enable', { patterns: [{ urlPattern: `${ORIGIN}/*`, requestStage: 'Request' }] });
      coverage.notes.push('users.A.bearer is added as an Authorization header to requests to the site (the app itself never saw a login).');
    }
    if (B.login?.path) {
      const err = await go(new URL(B.login.path, ORIGIN).href);
      if (err) throw new Error(`login page: ${err}`);
      for (const [sel, val] of Object.entries(B.login.fields || {})) {
        const r = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) return 'missing';
          const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          el.focus(); Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, ${JSON.stringify(String(val))});
          el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return 'ok'; })()`);
        if (r !== 'ok') throw new Error(`login: no element for ${sel} on ${B.login.path}`);
      }
      const firstField = Object.keys(B.login.fields || {})[0] || 'input';
      const sub = await evaluate(`(() => { const s = ${JSON.stringify(B.login.submit || '')}; const b = s ? document.querySelector(s) : null;
        if (b) { b.click(); return 'ok'; } const f = document.querySelector(${JSON.stringify(firstField)})?.form; if (f) { f.requestSubmit(); return 'ok'; } return 'missing'; })()`);
      if (sub !== 'ok') throw new Error(`login: no submit button ${B.login.submit || '(form)'}`);
      await sleep(800);
      await settle(10000);
      const after = await evaluate('location.pathname').catch(() => '?');
      coverage.login = `form submitted on ${B.login.path}; now on ${after}`;
      if (after === new URL(B.login.path, ORIGIN).pathname) coverage.notes.push(`Still on ${after} after logging in – check browser.login (selectors, password); results may be as an anonymous visitor.`);
    }
  }

  // --- open pages ---
  const queue = [BASE.href, ...[...(cfg.pages || []), ...(B.pages || [])].map((p) => new URL(p, ORIGIN).href)];
  const seenPages = new Set();
  const storage = { localStorage: {}, sessionStorage: {} };
  while (queue.length && seenPages.size < opt.maxPages) {
    const url = queue.shift().split('#')[0];
    if (seenPages.has(url) || !isSafePath(url)) continue;
    seenPages.add(url);
    const err = await go(url);
    if (err) { coverage.notes.push(`${short(url)}: ${err}`); continue; }
    coverage.pages.push(short(url));
    const snap = await evaluate(`(() => { try { const o = (s) => Object.fromEntries(Object.keys(s).map((k) => [k, s.getItem(k)]));
      return { local: o(localStorage), session: o(sessionStorage), links: [...document.querySelectorAll('a[href]')].map((a) => a.href) }; } catch (e) { return { links: [] }; } })()`).catch(() => null);
    if (!snap) continue;
    Object.assign(storage.localStorage, snap.local || {});
    Object.assign(storage.sessionStorage, snap.session || {});
    for (const l of snap.links || []) {
      try {
        const u = new URL(l);
        if (u.origin === ORIGIN && /^https?:$/.test(u.protocol) && !/\.(png|jpe?g|gif|svg|webp|pdf|zip|css|js|xml|txt|ico|mp4)$/i.test(u.pathname)) queue.push(u.href);
      } catch { /* ignore */ }
    }
  }
  await Promise.allSettled(bodyJobs);
  analyzeStorage('localStorage', null, storage.localStorage);
  analyzeStorage('sessionStorage', null, storage.sessionStorage);
  const { cookies } = await S('Network.getCookies', { urls: [ORIGIN] });
  analyzeCookies(cookies || [], BASE.protocol === 'https:');
  coverage.notes.push('Not covered: IndexedDB, service-worker caches, pages behind buttons or forms (only links were followed).');
}

// ---------- report ----------

function report() {
  findings.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  const counts = Object.fromEntries(SEV.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const rep = { tool: 'leakguard browser-check', base: ORIGIN, as: AS === 'anon' ? 'anonymous' : 'A', when: new Date().toISOString(), counts, findings, coverage: { ...coverage, canaries: canaries.length } };
  if (opt.out) fs.writeFileSync(opt.out, JSON.stringify(rep, null, 2));
  if (opt.json) {
    console.log(JSON.stringify(rep, null, 2));
  } else {
    console.log(`leakguard browser check (${coverage.mode}${coverage.browser ? `, ${coverage.browser}` : ''}): ${ORIGIN} as ${rep.as}`);
    console.log(`pages ${coverage.pages.length} | responses ${coverage.responses} | bodies checked ${coverage.bodies} | websocket frames ${coverage.webSocketFrames} | storage keys ${coverage.storageKeys.length} | cookies ${coverage.cookies.length}`);
    if (coverage.login) console.log(`login: ${coverage.login}`);
    if (coverage.thirdPartyHosts.length) console.log(`third-party hosts contacted: ${coverage.thirdPartyHosts.join(', ')}`);
    for (const n of coverage.notes) console.log(`note: ${n}`);
    if (!canaries.length) console.log('note: no canaries configured – other customers\' data can only be detected by field names');
    if (coverage.mode === 'live' && !coverage.pages.length) console.log('WARNING: no page could be opened – this result is NOT a clean bill of health.');
    console.log(`critical ${counts.critical} | high ${counts.high} | medium ${counts.medium} | low ${counts.low}\n`);
    for (const f of findings) {
      console.log(`[${f.severity.toUpperCase()}] ${f.title}`);
      console.log(`  where: ${f.where}`);
      if (f.evidence) console.log(`  evidence: ${f.evidence}`);
      if (f.fix) console.log(`  fix: ${f.fix}`);
    }
    if (!findings.length) console.log('No findings in what the browser received. Pages behind buttons/forms were not opened.');
  }
  process.exit(counts.critical ? 2 : counts.high ? 1 : 0);
}
