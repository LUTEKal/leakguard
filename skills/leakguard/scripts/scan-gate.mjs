#!/usr/bin/env node
// leakguard scan gate – Claude Code Stop hook.
// When Claude is about to end its turn and changed web files in this session (logged by secret-guard.mjs),
// it runs scan.mjs on those projects. CRITICAL/HIGH findings in the changed files block the stop, with the
// findings as the reason, so Claude fixes them (or tells the user why one is a false positive) before
// saying "done". Never loops: the same findings block at most MAX_BLOCKS times, then the user gets a warning.
// Only files changed in this session count, so old problems elsewhere in a project don't block anything.
// Fail-open on its own errors. Disable with LEAKGUARD_GUARD=off (everything) or LEAKGUARD_GATE=off (this gate).
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { readChanges, clearEntries, readGate, writeGate, sessionDir, norm } from './lib/state.mjs';

const MAX_BLOCKS = 2; // per set of findings
const MAX_CHAIN = 4; // stops blocked in a row, whatever the findings
const BUDGET_MS = 100000;
const SCAN = path.join(path.dirname(fileURLToPath(import.meta.url)), 'scan.mjs');
const TAG = 'leakguard scan gate';

const done = (obj) => { if (obj) process.stdout.write(JSON.stringify(obj)); process.exit(0); };

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

const off = (v) => /^(off|0|false|disabled?)$/i.test(v || '');
const rel = (root, file) => path.relative(root, file).split(path.sep).join('/');
const key = (s) => (process.platform === 'win32' ? s.toLowerCase() : s);

function scan(sid, g) {
  const marked = fs.existsSync(path.join(g.root, 'package.json')) || fs.existsSync(path.join(g.root, '.git'));
  const focus = path.join(sessionDir(sid), `focus-${crypto.createHash('sha1').update(norm(g.root)).digest('hex').slice(0, 12)}.txt`);
  fs.mkdirSync(path.dirname(focus), { recursive: true });
  fs.writeFileSync(focus, g.files.join('\n'));
  // a loose file outside any project: don't crawl the whole folder (Desktop, Downloads...)
  const args = [SCAN, g.root, '--json', '--focus-file', focus, ...(marked ? [] : ['--max-files', '1500'])];
  const r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 90000, maxBuffer: 64 * 1024 * 1024, windowsHide: true });
  try { fs.rmSync(focus, { force: true }); } catch { /* ignore */ }
  if (r.error || r.signal) return { error: r.error?.code === 'ETIMEDOUT' || r.signal ? 'timed out' : r.error.message };
  try { return JSON.parse(r.stdout); } catch { return { error: (r.stderr || 'no output').trim().slice(0, 200) }; }
}

function relevant(g, report) {
  const mine = new Set(g.files.map((f) => key(rel(g.root, f))));
  const out = [];
  for (const f of report.findings || []) {
    if (!['critical', 'high'].includes(f.severity) || !f.file) continue;
    let hit = mine.has(key(f.file));
    if (!hit && g.touchedAt) {
      try { hit = fs.statSync(path.join(g.root, f.file)).mtimeMs >= g.touchedAt; } catch { /* gone */ }
    }
    if (hit) out.push({ ...f, root: g.root });
  }
  return out;
}

function describe(findings) {
  const lines = [];
  for (const f of findings.slice(0, 8)) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`  at: ${path.join(f.root, f.file)}${f.line ? `:${f.line}` : ''}`);
    if (f.evidence) lines.push(`  evidence: ${f.evidence}`);
    if (f.fix) lines.push(`  fix: ${f.fix}`);
  }
  if (findings.length > 8) lines.push(`… and ${findings.length - 8} more.`);
  return lines.join('\n');
}

try {
  if (off(process.env.LEAKGUARD_GUARD) || off(process.env.LEAKGUARD_GATE)) done();
  const input = JSON.parse(await readStdin() || '{}');
  const sid = input.session_id;
  if (!sid) done();
  const groups = readChanges(sid);
  const gate = readGate(sid);
  const pending = gate.pending || null;
  if (!groups.size && !pending) done();

  // unresolved findings from the last stop are checked again, even if nothing new was changed
  for (const p of pending?.groups || []) {
    const k = norm(p.root);
    const g = groups.get(k) || { root: p.root, files: [], touchedAt: null, entries: [] };
    g.files = [...new Set([...g.files, ...p.files])];
    if (p.touchedAt) g.touchedAt = g.touchedAt ? Math.min(g.touchedAt, p.touchedAt) : p.touchedAt;
    groups.set(k, g);
  }

  const started = Date.now();
  const findings = [];
  const notes = [];
  const scanned = [];
  for (const g of [...groups.values()].slice(0, 5)) {
    if (!fs.existsSync(g.root)) continue;
    if (Date.now() - started > BUDGET_MS) { notes.push(`${g.root}: not scanned (time budget)`); continue; }
    const report = scan(sid, g);
    if (report.error) { notes.push(`${g.root}: scan failed (${report.error})`); continue; }
    scanned.push(g);
    findings.push(...relevant(g, report));
  }
  clearEntries([...groups.values()].flatMap((g) => g.entries));

  const chain = input.stop_hook_active ? (gate.chain || 0) : 0;
  if (!findings.length) {
    writeGate(sid, {});
    done(notes.length ? { systemMessage: `${TAG}: ${notes.join('; ')}` } : null);
  }

  const fingerprint = crypto.createHash('sha1')
    .update(findings.map((f) => `${f.id}|${norm(f.root)}|${f.file}|${f.evidence || ''}`).sort().join('\n')).digest('hex');
  const blocks = pending?.fingerprint === fingerprint ? (pending.blocks || 0) + 1 : 1;
  const summary = `${findings.length} CRITICAL/HIGH finding(s) in files changed in this session`;

  if (blocks > MAX_BLOCKS || chain >= MAX_CHAIN) {
    writeGate(sid, {});
    done({
      systemMessage: `${TAG}: ${summary} are still open after ${MAX_BLOCKS} attempts – not blocking any more:\n${describe(findings)}`,
    });
  }

  writeGate(sid, {
    chain: chain + 1,
    pending: {
      fingerprint, blocks,
      groups: scanned.filter((g) => findings.some((f) => f.root === g.root)).map((g) => ({ root: g.root, files: g.files, touchedAt: g.touchedAt })),
    },
  });
  const roots = [...new Set(findings.map((f) => f.root))];
  done({
    decision: 'block',
    reason: `${TAG} (attempt ${blocks} of ${MAX_BLOCKS}): scan.mjs found ${summary}. `
      + 'Fix them before you finish; the check runs again when you stop. If one is a false positive, or the user knowingly '
      + 'accepted the risk, tell the user that in one sentence instead of changing code. If you are only stopping to ask '
      + 'the user something, mention these findings in your question.\n\n'
      + `${describe(findings)}\n\nFull report: ${roots.map((r) => `node "${SCAN}" "${r}"`).join(' ; ')}`,
    systemMessage: `${TAG}: ${summary} – asking Claude to fix them (attempt ${blocks} of ${MAX_BLOCKS}).`,
  });
} catch {
  // fail open: never trap the session because of the gate itself
}
process.exit(0);
