#!/usr/bin/env node
// leakguard installer for setups without the plugin system.
// Copies the skill to ~/.claude/skills/leakguard and (optionally) registers its hooks in
// ~/.claude/settings.json. If you installed leakguard as a plugin, you don't need this.
//
//   node install.mjs                 install / update the skill
//   node install.mjs --with-hook     also add the hooks: secret guard (PreToolUse) and scan gate (Stop);
//                                    backs up settings.json first
//   node install.mjs --uninstall     remove the skill and the hook entries
//   options: --target <skills dir>   (default ~/.claude/skills)
//            --settings <file>       (default ~/.claude/settings.json)
//            --dry-run               show what would change
//   turn the hooks off for one session: LEAKGUARD_GUARD=off (both) or LEAKGUARD_GATE=off (scan gate)
//   leftovers of the old name (f12-proof skill folder and hooks) are removed on install and uninstall.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
function usageError(msg) {
  console.error(`install.mjs: ${msg}\nRun "node install.mjs --help" for the options.`);
  process.exit(1);
}
/** Value of an option such as --target <dir>; a missing value or another --option is an error. */
function value(f) {
  const i = argv.indexOf(f);
  if (i < 0) return null;
  const v = argv[i + 1];
  if (v === undefined || v === '' || v.startsWith('--')) usageError(`${f} needs a value, e.g. ${f} ${f === '--target' ? '~/.claude/skills' : '~/.claude/settings.json'}`);
  return v;
}
if (flag('--help') || flag('-h')) {
  console.log(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 14).map((l) => l.replace(/^\/\/ ?/, '')).join('\n'));
  process.exit(0);
}
const KNOWN = new Set(['--with-hook', '--uninstall', '--target', '--settings', '--dry-run', '--help', '-h']);
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--target' || argv[i] === '--settings') { i++; continue; }
  if (!KNOWN.has(argv[i])) usageError(`unknown option ${argv[i]}`);
}

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) { console.error(`Node.js 20+ is required (found ${process.versions.node}).`); process.exit(1); }

const claudeDir = path.join(os.homedir(), '.claude');
const expandHome = (p) => (p === '~' || /^~[\\/]/.test(p) ? path.join(os.homedir(), p.slice(1)) : p);
const skillsDir = path.resolve(expandHome(value('--target') || path.join(claudeDir, 'skills')));
const settingsFile = path.resolve(expandHome(value('--settings') || path.join(claudeDir, 'settings.json')));
const dest = path.join(skillsDir, 'leakguard');
const legacyDest = path.join(skillsDir, 'f12-proof');
const src = path.join(here, 'skills', 'leakguard');
const dry = flag('--dry-run');
const log = (m) => console.log(`${dry ? '[dry-run] ' : ''}${m}`);

// Must match hooks/hooks.json (the test suite checks this). Write/Edit cover file changes,
// Bash runs on Linux and macOS, PowerShell on Windows.
const HOOK_MATCHER = 'Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell';
// Our hook entries, under the current name or the old one (f12-proof).
const OUR_HOOK = /(?:^|[\\/])(?:leakguard|f12-proof)[\\/](?:.*[\\/])?(?:secret-guard|scan-gate)\.mjs\b/;
const isOurHook = (h) => [h?.command, ...(Array.isArray(h?.args) ? h.args : [])].some((x) => typeof x === 'string' && OUR_HOOK.test(x));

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
/** Removes a skill folder only if its SKILL.md says it is ours (never a random folder of the same name). */
function removeSkillDir(dir, name) {
  const md = path.join(dir, 'SKILL.md');
  if (!fs.existsSync(md) || !new RegExp(`^name:\\s*${name}\\s*$`, 'm').test(fs.readFileSync(md, 'utf8'))) return false;
  log(`removing ${dir}`);
  if (!dry) fs.rmSync(dir, { recursive: true, force: true });
  return true;
}

if (flag('--uninstall')) {
  const a = removeSkillDir(dest, 'leakguard');
  const b = removeSkillDir(legacyDest, 'f12-proof');
  if (!a && !b) console.log(`no leakguard skill at ${dest}`);
  const settings = readSettings();
  const removed = removeOurHooks(settings);
  if (removed) { log(`removing ${removed} leakguard hook entr${removed === 1 ? 'y' : 'ies'} from ${settingsFile}`); writeSettings(settings); }
  console.log('Done. Start a new Claude Code session.');
  process.exit(0);
}

if (!fs.existsSync(path.join(src, 'SKILL.md'))) { console.error(`Cannot find ${src} – run this from the cloned repository.`); process.exit(1); }
if (path.resolve(src) === path.resolve(dest)) { console.error('Source and target are the same folder.'); process.exit(1); }

removeSkillDir(legacyDest, 'f12-proof'); // the old name would load the same rules twice
log(`installing skill: ${src} -> ${dest}`);
if (!dry) {
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(skillsDir, { recursive: true });
  fs.cpSync(src, dest, { recursive: true });
}

// hooks of the old name point at the folder removed above: move them to the new one
const LEGACY_HOOK = /(?:^|[\\/])f12-proof[\\/]/;
const legacyHooks = ['PreToolUse', 'Stop'].some((e) => (readSettings().hooks?.[e] || []).some((g) => (g.hooks || []).some((h) => isOurHook(h) && [h.command, ...(h.args || [])].some((x) => typeof x === 'string' && LEGACY_HOOK.test(x)))));
if (legacyHooks) log('found hooks of the old name f12-proof: replacing them with leakguard hooks');

if (flag('--with-hook') || legacyHooks) {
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
