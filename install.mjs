#!/usr/bin/env node
// f12-proof installer for setups without the plugin system.
// Copies the skill to ~/.claude/skills/f12-proof and (optionally) registers its hooks in
// ~/.claude/settings.json. If you installed f12-proof as a plugin, you don't need this.
//
//   node install.mjs                 install / update the skill
//   node install.mjs --with-hook     also add the hooks: secret guard (PreToolUse) and scan gate (Stop);
//                                    backs up settings.json first
//   node install.mjs --uninstall     remove the skill and the hook entry
//   options: --target <skills dir>   (default ~/.claude/skills)
//            --settings <file>       (default ~/.claude/settings.json)
//            --dry-run               show what would change
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
const value = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : null; };
if (flag('--help') || flag('-h')) {
  console.log(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 13).map((l) => l.replace(/^\/\/ ?/, '')).join('\n'));
  process.exit(0);
}

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) { console.error(`Node.js 20+ is required (found ${process.versions.node}).`); process.exit(1); }

const claudeDir = path.join(os.homedir(), '.claude');
const skillsDir = path.resolve(value('--target') || path.join(claudeDir, 'skills'));
const settingsFile = path.resolve(value('--settings') || path.join(claudeDir, 'settings.json'));
const dest = path.join(skillsDir, 'f12-proof');
const src = path.join(here, 'skills', 'f12-proof');
const dry = flag('--dry-run');
const log = (m) => console.log(`${dry ? '[dry-run] ' : ''}${m}`);

const HOOK_MATCHER = 'Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell';
const isOurHook = (h) => [h?.command, ...(h?.args || [])].some((x) => typeof x === 'string' && /f12-proof[\\/].*(secret-guard|scan-gate)\.mjs/.test(x));

function readSettings() {
  if (!fs.existsSync(settingsFile)) return {};
  const raw = fs.readFileSync(settingsFile, 'utf8');
  try { return JSON.parse(raw); } catch {
    console.error(`${settingsFile} is not valid JSON – not touching it. Fix it or add the hook by hand (see README).`);
    process.exit(1);
  }
}
function writeSettings(obj) {
  if (dry) { log(`would write ${settingsFile}`); return; }
  if (fs.existsSync(settingsFile)) {
    const backup = `${settingsFile}.bak-${new Date().toISOString().replace(/[:.]/g, '-')}`;
    fs.copyFileSync(settingsFile, backup);
    console.log(`backup: ${backup}`);
  }
  fs.mkdirSync(path.dirname(settingsFile), { recursive: true });
  fs.writeFileSync(settingsFile, `${JSON.stringify(obj, null, 2)}\n`);
}
function removeOurHooks(settings) {
  let removed = 0;
  for (const event of ['PreToolUse', 'Stop']) {
    const list = settings?.hooks?.[event];
    if (!Array.isArray(list)) continue;
    settings.hooks[event] = list
      .map((group) => {
        const hooks = (group.hooks || []).filter((h) => { const ours = isOurHook(h); if (ours) removed++; return !ours; });
        return { ...group, hooks };
      })
      .filter((group) => group.hooks.length);
    if (!settings.hooks[event].length) delete settings.hooks[event];
  }
  if (settings.hooks && !Object.keys(settings.hooks).length) delete settings.hooks;
  return removed;
}

if (flag('--uninstall')) {
  if (fs.existsSync(path.join(dest, 'SKILL.md')) && /name:\s*f12-proof/.test(fs.readFileSync(path.join(dest, 'SKILL.md'), 'utf8'))) {
    log(`removing ${dest}`);
    if (!dry) fs.rmSync(dest, { recursive: true, force: true });
  } else {
    console.log(`no f12-proof skill at ${dest}`);
  }
  const settings = readSettings();
  const removed = removeOurHooks(settings);
  if (removed) { log(`removing ${removed} f12-proof hook entr${removed === 1 ? 'y' : 'ies'} from ${settingsFile}`); writeSettings(settings); }
  console.log('Done. Start a new Claude Code session.');
  process.exit(0);
}

if (!fs.existsSync(path.join(src, 'SKILL.md'))) { console.error(`Cannot find ${src} – run this from the cloned repository.`); process.exit(1); }
if (path.resolve(src) === path.resolve(dest)) { console.error('Source and target are the same folder.'); process.exit(1); }

log(`installing skill: ${src} -> ${dest}`);
if (!dry) {
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(skillsDir, { recursive: true });
  fs.cpSync(src, dest, { recursive: true });
}

if (flag('--with-hook')) {
  const script = (n) => path.join(dest, 'scripts', n).split(path.sep).join('/');
  const settings = readSettings();
  removeOurHooks(settings);
  settings.hooks = settings.hooks || {};
  settings.hooks.PreToolUse = settings.hooks.PreToolUse || [];
  settings.hooks.PreToolUse.push({ matcher: HOOK_MATCHER, hooks: [{ type: 'command', command: 'node', args: [script('secret-guard.mjs')], timeout: 60 }] });
  settings.hooks.Stop = settings.hooks.Stop || [];
  settings.hooks.Stop.push({ hooks: [{ type: 'command', command: 'node', args: [script('scan-gate.mjs')], timeout: 120 }] });
  log(`adding the secret-guard and scan-gate hooks to ${settingsFile}`);
  writeSettings(settings);
} else {
  console.log('Skill only. Add --with-hook to also block secrets in writes, commands, commits and npm publishes,');
  console.log('and to scan the files Claude changed before it says "done".');
}
console.log('Done. Start a new Claude Code session so the skill is loaded.');
