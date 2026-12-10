#!/usr/bin/env node
// leakguard command line: one entry point for the scripts in skills/leakguard/scripts.
// (Not in bin/: inside a Claude Code plugin that folder has a special meaning.)
//   npx github:LUTEKal/leakguard scan [dir]       works without installing anything
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const scripts = path.join(root, 'skills', 'leakguard', 'scripts');
const COMMANDS = {
  scan: path.join(scripts, 'scan.mjs'),
  'export-rules': path.join(scripts, 'export-rules.mjs'),
  probe: path.join(scripts, 'probe.mjs'),
  'browser-check': path.join(scripts, 'browser-check.mjs'),
  install: path.join(root, 'install.mjs'),
};
const version = () => { try { return JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version; } catch { return '?'; } };

const HELP = `leakguard ${version()} – keep API keys and customer data out of what the browser (F12) can see

  leakguard scan [dir] [--fix-prompt] [--json] [--out file]
                     static scan of a web project (default dir: the current folder);
                     exit code 2 = critical, 1 = high, 0 = nothing above medium
  leakguard export-rules --cursor | --codex | --windsurf | --all
                     write the leakguard rules for Cursor, OpenAI Codex (AGENTS.md) or Windsurf
  leakguard probe --base <url> [--config file]
                     read-only "normal user" leak test of your own running site
  leakguard browser-check --base <url> --config file
                     what a logged-in user's real browser receives (headless Chrome/Edge)
  leakguard install [--with-hook]
                     install the Claude Code skill and hooks without the plugin system

  leakguard <command> --help   options of one command
  Run it without installing:   npx github:LUTEKal/leakguard scan
  Docs: https://github.com/LUTEKal/leakguard`;

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') { console.log(HELP); process.exit(0); }
if (cmd === '--version' || cmd === '-v') { console.log(version()); process.exit(0); }
if (!COMMANDS[cmd]) {
  console.error(`leakguard: unknown command "${cmd}"\n\n${HELP}`);
  process.exit(1);
}
const [major] = process.versions.node.split('.').map(Number);
if (major < 20) { console.error(`leakguard needs Node.js 20 or newer (found ${process.versions.node}).`); process.exit(1); }

const r = spawnSync(process.execPath, [COMMANDS[cmd], ...rest], { stdio: 'inherit' });
if (r.error) { console.error(`leakguard: ${r.error.message}`); process.exit(3); }
process.exit(r.status ?? 3);
