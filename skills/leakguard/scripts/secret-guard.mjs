#!/usr/bin/env node
// leakguard secret guard – Claude Code PreToolUse hook.
// Blocks: secrets written into client code / example files / docs, secret values behind client-exposed
// env prefixes (VITE_, NEXT_PUBLIC_, ...), guessable signing secrets, literal secrets in shell commands,
// and git commits / npm publishes that would include .env, Claude settings or key files.
// It also logs which web files Claude changes, so the Stop gate (scan-gate.mjs) can scan them.
// Never blocks on its own errors (fail-open). Disable with the env var LEAKGUARD_GUARD=off.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  findSecrets, findWeakSecretAssignments, findClientEnvUsage, assessClientEnv, parseEnv,
  isEnvFile, isExampleFile, sensitiveFileReason, maskSecret,
} from './lib/patterns.mjs';
import { recordEdit, recordTouch } from './lib/state.mjs';

const TAG = 'leakguard secret guard';

function deny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `${TAG}: ${reason}` },
    systemMessage: `${TAG} blocked a tool call: ${reason.split('\n')[0]}`,
  }));
  process.exit(0);
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

const baseName = (p) => String(p || '').split(/[\\/]/).pop();
const posix = (p) => String(p || '').split('\\').join('/');

function fileKind(filePath) {
  const p = posix(filePath);
  const b = baseName(p);
  if (isEnvFile(b)) return isExampleFile(b) ? 'env-example' : 'env';
  if (/\.(md|mdx|txt|rst|adoc)$/i.test(b)) return 'docs';
  if (/(^|\/)(test|tests|__tests__|spec|fixtures|__mocks__|e2e|cypress|playwright)\//.test(p) || /\.(test|spec)\.[cm]?[jt]sx?$/.test(b)) return 'test';
  return 'code';
}

const SECRET_HELP = 'Keep real keys only in a gitignored .env (or the host\'s secret settings), read them in server code '
  + '(API route / serverless function), and call that endpoint from the browser. In examples and docs use an obvious '
  + 'placeholder such as sk-your-key-here. If the user pasted a key into chat, ask them to put it into .env themselves.';

// ---------- file writes ----------

function checkFileContent(filePath, text) {
  if (!text) return;
  const kind = fileKind(filePath);
  const name = baseName(filePath);

  if (kind === 'env' || kind === 'env-example') {
    for (const { name: v, value, line } of parseEnv(text)) {
      const c = assessClientEnv(v, value);
      if (c?.verdict === 'secret') {
        deny(`${name} line ${line}: ${v} uses the ${c.prefix} prefix, so its value is bundled into the JavaScript every visitor downloads, `
          + `but the ${c.reason === 'value' ? 'value' : 'name'} marks it as a secret.\nRename it without ${c.prefix} (e.g. ${v.slice(c.prefix.length)}) and read it only in server code. `
          + 'Public-by-design keys (Supabase anon/publishable, Firebase web config, Stripe pk_, restricted Maps key) are fine with a public prefix.');
      }
    }
    if (kind === 'env') return; // other secrets belong in .env – that is the right place
  }

  const secrets = findSecrets(text).filter((s) => s.kind === 'secret' && !s.local);
  if (secrets.length) {
    const s = secrets[0];
    const where = kind === 'env-example' ? 'an example env file (these get committed)'
      : kind === 'docs' ? 'documentation' : kind === 'test' ? 'a test file' : 'source code';
    deny(`writing ${s.label} (${maskSecret(s.value)}) into ${where}: ${name}.\n${SECRET_HELP}`);
  }

  if (kind === 'code') {
    const bad = findClientEnvUsage(text).find((u) => u.kind === 'secret');
    if (bad) {
      deny(`${name} reads ${bad.name}. Its client prefix makes the build tool inline the value into the browser bundle, `
        + `so anyone can read it with F12.\nUse a server-only variable name and move the call to a server route/function.`);
    }
  }

  if (kind === 'code' || kind === 'env-example') {
    const w = findWeakSecretAssignments(text)[0];
    if (w) {
      const fix = kind === 'env-example'
        ? 'Leave the value empty in the example (people copy it to .env and deploy it) and add a comment on how to generate one: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'base64url\'))".'
        : 'Generate a random value with node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'base64url\'))", '
          + 'keep it in .env, read it via process.env and fail at startup if it is missing (no || \'fallback\').';
      if (w.id === 'secret-fallback-literal') deny(`${name}: process.env.${w.name} falls back to a hardcoded value when the env var is missing – production would silently run with a public secret.\n${fix}`);
      else if (w.id === 'jwt-literal-secret') deny(`${name}: jwt.sign() is called with a literal secret – anyone who reads the repo can forge tokens.\n${fix}`);
      else deny(`${name}: ${w.name} is set to the guessable value "${w.value}" – attackers try these first to forge sessions/JWTs.\n${fix}`);
    }
  }
}

// ---------- shell commands ----------

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 8000, maxBuffer: 32 * 1024 * 1024 });
}
function inRepo(cwd) {
  try { return git(cwd, ['rev-parse', '--is-inside-work-tree']).trim() === 'true'; } catch { return false; }
}
function lines(s) { return String(s || '').split(/\r?\n/).filter(Boolean); }

function splitSegments(cmd) {
  return cmd.split(/&&|\|\||;|\r?\n|\|/).map((s) => s.trim()).filter(Boolean);
}
function tokens(seg) {
  return (seg.match(/"[^"]*"|'[^']*'|\S+/g) || []).map((t) => t.replace(/^["']|["']$/g, ''));
}

function scanAddedDiff(diff, label) {
  let file = '';
  for (const l of diff.split(/\r?\n/)) {
    if (l.startsWith('+++ ')) { file = l.replace(/^\+\+\+ (b\/)?/, ''); continue; }
    if (!l.startsWith('+') || l.startsWith('+++')) continue;
    if (/(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/.test(file)) continue;
    const s = findSecrets(l.slice(1)).find((x) => x.kind === 'secret' && !x.local);
    if (s) deny(`${label}: ${file} adds ${s.label} (${maskSecret(s.value)}).\nUnstage it (git restore --staged "${file}"), move the value to a gitignored .env, and rotate the key if it was ever pushed.`);
  }
}

function checkCommit(cwd, seg, addsAll) {
  if (!inRepo(cwd)) return;
  const t = tokens(seg);
  const commitAll = t.some((x) => x === '-a' || x === '--all' || /^-[a-zA-Z]*a[a-zA-Z]*$/.test(x) && !x.startsWith('--'));
  let names = [];
  try { names.push(...git(cwd, ['diff', '--cached', '--name-only']).split(/\r?\n/)); } catch { /* ignore */ }
  if (commitAll || addsAll) {
    try { names.push(...lines(git(cwd, ['diff', '--name-only']))); } catch { /* ignore */ }
  }
  if (addsAll) {
    try { names.push(...lines(git(cwd, ['ls-files', '--others', '--exclude-standard']))); } catch { /* ignore */ }
  }
  names = [...new Set(names.filter(Boolean))];
  for (const n of names) {
    const why = sensitiveFileReason(n);
    if (why && !(why.startsWith('.npmrc') && !npmrcHasToken(path.join(cwd, n)))) {
      deny(`this commit would include ${n} (${why}).\nRun git restore --staged "${n}" (or git rm --cached "${n}" if it is already tracked), add it to .gitignore, then commit again. If it ever reached a remote, rotate every secret in it.`);
    }
  }
  try { scanAddedDiff(git(cwd, ['diff', '--cached', '-U0', '--no-color', '--no-ext-diff']), 'staged changes'); } catch { /* ignore */ }
  if (commitAll || addsAll) {
    try { scanAddedDiff(git(cwd, ['diff', '-U0', '--no-color', '--no-ext-diff']), 'changes this commit would include'); } catch { /* ignore */ }
  }
  if (addsAll) {
    let untracked = [];
    try { untracked = lines(git(cwd, ['ls-files', '--others', '--exclude-standard'])).slice(0, 300); } catch { /* ignore */ }
    for (const f of untracked) {
      try {
        const abs = path.join(cwd, f);
        if (fs.statSync(abs).size > 1024 * 1024) continue;
        const text = fs.readFileSync(abs, 'utf8');
        if (text.includes('\u0000')) continue;
        const s = findSecrets(text).find((x) => x.kind === 'secret' && !x.local);
        if (s) deny(`new file ${f} contains ${s.label} (${maskSecret(s.value)}) and would be committed.\nMove the value to a gitignored .env and use a placeholder in the file.`);
      } catch { /* ignore */ }
    }
  }
}

function npmrcHasToken(file) {
  try { return /_authToken\s*=\s*[^$\s]/.test(fs.readFileSync(file, 'utf8')); } catch { return false; }
}

function checkGitAdd(cwd, seg) {
  const t = tokens(seg);
  const i = t.indexOf('add');
  const args = t.slice(i + 1);
  const force = args.some((a) => a === '-f' || a === '--force');
  for (const a of args.filter((x) => !x.startsWith('-'))) {
    const why = sensitiveFileReason(a);
    if (why && !(why.startsWith('.npmrc') && !npmrcHasToken(path.join(cwd, a)))) {
      deny(`git add ${a}: ${why} must never be committed.${force ? ' (-f overrides .gitignore on purpose – don\'t.)' : ''}\nAdd it to .gitignore instead.`);
    }
  }
  return args.some((a) => a === '.' || a === '-A' || a === '--all' || a === '*' || a === ':/' || a === '-u');
}

function checkPublish(cwd, seg) {
  const t = tokens(seg);
  const i = t.indexOf('publish');
  const target = t.slice(i + 1).find((x) => !x.startsWith('-'));
  let dir = cwd;
  if (target && fs.existsSync(path.resolve(cwd, target)) && fs.statSync(path.resolve(cwd, target)).isDirectory()) dir = path.resolve(cwd, target);
  if (!fs.existsSync(path.join(dir, 'package.json'))) return;
  let out;
  try {
    const opts = { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 45000, maxBuffer: 32 * 1024 * 1024 };
    // npm is a .cmd shim on Windows; run it through cmd.exe with a fixed command line (no user input inside)
    out = process.platform === 'win32'
      ? execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm pack --dry-run --json --ignore-scripts'], opts)
      : execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], opts);
  } catch { return; }
  let files = [];
  try { files = (JSON.parse(out)[0]?.files || []).map((f) => f.path); } catch { return; }
  for (const f of files) {
    const why = sensitiveFileReason(f) || (/(^|\/)\.claude\//.test(posix(f)) ? 'Claude Code project settings' : null);
    if (why) deny(`npm publish would upload ${f} (${why}) to the public registry.\nAdd "files": ["dist"] (or the real output folders) to package.json, check with npm pack --dry-run, then publish.`);
  }
}

function checkCommand(cmd, cwd) {
  const secret = findSecrets(cmd).find((s) => s.kind === 'secret' && !s.local);
  if (secret) {
    deny(`the command contains a literal ${secret.label} (${maskSecret(secret.value)}). Commands are stored in the transcript, `
      + 'shell history and – after "Yes, don\'t ask again" – in .claude/settings.local.json, which has leaked to GitHub and npm.\n'
      + 'Reference an environment variable instead ($OPENAI_API_KEY in bash, $env:OPENAI_API_KEY in PowerShell) and ask the user to put the value into .env themselves.');
  }
  let addsAll = false;
  for (const seg of splitSegments(cmd)) {
    const t = tokens(seg);
    const gi = t.findIndex((x) => /(^|[\\/])git(\.exe)?$/.test(x));
    if (gi >= 0) {
      let sub = null;
      let gitCwd = cwd;
      for (let k = gi + 1; k < t.length; k++) {
        if (t[k] === '-C' && t[k + 1]) { gitCwd = path.resolve(cwd, t[k + 1]); k++; continue; }
        if (t[k] === '-c' || t[k] === '--git-dir' || t[k] === '--work-tree') { k++; continue; }
        if (t[k].startsWith('-')) continue;
        sub = t[k];
        break;
      }
      if (sub === 'add' && checkGitAdd(gitCwd, seg)) addsAll = true;
      if (sub === 'commit') checkCommit(gitCwd, seg, addsAll);
    }
    const pi = t.findIndex((x) => /(^|[\\/])(npm|pnpm|yarn|bun)(\.cmd|\.exe)?$/.test(x));
    if (pi >= 0 && t.slice(pi + 1).includes('publish')) checkPublish(cwd, seg);
  }
}

// ---------- change log for the Stop gate (scan-gate.mjs) ----------

// Shell commands that may write project files: redirects, in-place edits, copies, package scripts, builds.
const MAY_WRITE = /(>|\btee\b|\bsed\b[^|;&]*\s-i|\bperl\b[^|;&]*\s-[a-z]*i|\b(Set|Add)-Content\b|\bOut-File\b|\bNew-Item\b|\b(Copy|Move)-Item\b|\b(cp|mv|install|rsync|unzip|tar|patch)\s|\b(npm|npx|pnpm|yarn|bun|deno|node|python3?|php|composer)\b|\bgit\s+(apply|am|checkout|restore|merge|pull|rebase|stash|cherry-pick|reset|switch)\b)/;

function recordChange(sid, tool, ti, cwd) {
  if (!sid) return;
  try {
    if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit') recordEdit(sid, ti.file_path, cwd);
    else if (tool === 'NotebookEdit') recordEdit(sid, ti.notebook_path, cwd);
    else if ((tool === 'Bash' || tool === 'PowerShell') && MAY_WRITE.test(String(ti.command || ''))) recordTouch(sid, cwd);
  } catch { /* the log is best-effort */ }
}

// ---------- main ----------

try {
  if (/^(off|0|false|disabled?)$/i.test(process.env.LEAKGUARD_GUARD || '')) process.exit(0);
  const input = JSON.parse(await readStdin() || '{}');
  const tool = input.tool_name || '';
  const ti = input.tool_input || {};
  const cwd = input.cwd && fs.existsSync(input.cwd) ? input.cwd : process.cwd();
  recordChange(input.session_id, tool, ti, cwd);
  if (tool === 'Write') checkFileContent(ti.file_path, ti.content);
  else if (tool === 'Edit') checkFileContent(ti.file_path, ti.new_string);
  else if (tool === 'MultiEdit') for (const e of ti.edits || []) checkFileContent(ti.file_path, e.new_string);
  else if (tool === 'NotebookEdit') checkFileContent(ti.notebook_path, ti.new_source);
  else if (tool === 'Bash' || tool === 'PowerShell') checkCommand(String(ti.command || ''), cwd);
} catch {
  // fail open: never break the session because of the guard itself
}
process.exit(0);
