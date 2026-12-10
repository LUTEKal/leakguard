// f12-proof: per-session state shared by the PreToolUse guard (records what Claude changes) and the
// Stop gate (scans it). One small file per changed path, so parallel tool calls never race.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const BASE = process.env.F12_PROOF_STATE_DIR || path.join(os.tmpdir(), 'f12-proof-state');
const WEEK = 7 * 24 * 3600 * 1000;

const safeId = (sid) => String(sid || '').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 80);
const sha = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 16);
export const sessionDir = (sid) => path.join(BASE, safeId(sid));
export const norm = (p) => {
  const r = path.resolve(String(p)).split('\\').join('/');
  return process.platform === 'win32' ? r.toLowerCase() : r;
};

const WEB_EXT = /\.(html?|[cm]?[jt]sx?|vue|svelte|astro|php|py|rb|sql|rules)$/i;
const WEB_NAME = /^(\.env(\..+)?|.*\.env|_headers|_redirects|vercel\.json|netlify\.toml|firebase\.json|database\.rules\.json|(next|vite|nuxt|astro|svelte)\.config\.[cm]?[jt]s)$/i;

/** Files whose changes can introduce web security problems (and that scan.mjs understands). */
export function isWebFile(file) {
  const b = String(file).split(/[\\/]/).pop();
  if (/\.(test|spec)\.[cm]?[jt]sx?$/i.test(b)) return false;
  return WEB_EXT.test(b) || WEB_NAME.test(b);
}

/** Nearest folder at or above dir with package.json or .git, or null. Stops at the home folder. */
export function markerRoot(dir) {
  const home = norm(os.homedir());
  let d = path.resolve(dir);
  for (let i = 0; i < 12; i++) {
    if (norm(d) === home) return null;
    if (fs.existsSync(path.join(d, 'package.json')) || fs.existsSync(path.join(d, '.git'))) return d;
    const up = path.dirname(d);
    if (up === d) return null;
    d = up;
  }
  return null;
}

/** Project folder of a changed file: the marked project root, else the file's own folder. */
export const projectRoot = (file) => markerRoot(path.dirname(path.resolve(file))) || path.dirname(path.resolve(file));

// Scratch files in the temp folder are not projects (the test suite opts in with F12_PROOF_ALLOW_TMP=1).
const inTmp = (p) => process.env.F12_PROOF_ALLOW_TMP !== '1' && norm(p).startsWith(`${norm(os.tmpdir())}/`);

function prune() {
  try {
    for (const d of fs.readdirSync(BASE)) {
      const p = path.join(BASE, d);
      if (Date.now() - fs.statSync(p).mtimeMs > WEEK) fs.rmSync(p, { recursive: true, force: true });
    }
  } catch { /* ignore */ }
}

/** Write/Edit of a file. */
export function recordEdit(sid, file, cwd) {
  if (!sid || !file) return;
  const abs = path.resolve(cwd || process.cwd(), String(file));
  if (!isWebFile(abs) || inTmp(abs)) return;
  const dir = path.join(sessionDir(sid), 'edits');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, sha(norm(abs))), JSON.stringify({ file: abs, root: projectRoot(abs) }));
  if (Math.random() < 0.05) prune();
}

/** A shell command that may write files (sed -i, >, a build...) inside a marked project. The gate then
 *  looks at files of that project modified after this moment. The earliest moment is kept. */
export function recordTouch(sid, cwd) {
  if (!sid || !cwd) return;
  const root = markerRoot(cwd);
  if (!root || inTmp(root)) return;
  const dir = path.join(sessionDir(sid), 'touches');
  fs.mkdirSync(dir, { recursive: true });
  const f = path.join(dir, sha(norm(root)));
  if (!fs.existsSync(f)) fs.writeFileSync(f, JSON.stringify({ root, at: Date.now() - 2000 }));
}

/** @returns {Map<string, {root:string, files:string[], touchedAt:number|null, entries:string[]}>} keyed by norm(root) */
export function readChanges(sid) {
  const groups = new Map();
  const get = (root) => {
    const k = norm(root);
    if (!groups.has(k)) groups.set(k, { root, files: [], touchedAt: null, entries: [] });
    return groups.get(k);
  };
  for (const sub of ['edits', 'touches']) {
    const dir = path.join(sessionDir(sid), sub);
    let names = [];
    try { names = fs.readdirSync(dir); } catch { continue; }
    for (const n of names) {
      const entry = path.join(dir, n);
      try {
        const rec = JSON.parse(fs.readFileSync(entry, 'utf8'));
        const g = get(rec.root);
        if (rec.file) g.files.push(rec.file);
        if (rec.at) g.touchedAt = g.touchedAt ? Math.min(g.touchedAt, rec.at) : rec.at;
        g.entries.push(entry);
      } catch { /* ignore broken entries */ }
    }
  }
  return groups;
}

export function clearEntries(entries) {
  for (const e of entries) { try { fs.rmSync(e, { force: true }); } catch { /* ignore */ } }
}

export function readGate(sid) {
  try { return JSON.parse(fs.readFileSync(path.join(sessionDir(sid), 'gate.json'), 'utf8')); } catch { return {}; }
}
export function writeGate(sid, data) {
  try {
    fs.mkdirSync(sessionDir(sid), { recursive: true });
    fs.writeFileSync(path.join(sessionDir(sid), 'gate.json'), JSON.stringify(data));
  } catch { /* ignore */ }
}
