<p align="center">
  <img src=".github/assets/banner.png" alt="leakguard: Nothing secret reaches F12. Real output: the secret guard denies writing an OpenAI key into source code, and a scan of a demo shop fails with 8 critical findings." width="100%">
</p>

<p align="center">
  <a href="https://github.com/LUTEKal/leakguard/actions/workflows/test.yml"><img src="https://github.com/LUTEKal/leakguard/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A520-339933" alt="Node >= 20">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies">
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-D97757" alt="Claude Code plugin">
</p>

<p align="center">
  <b>English</b> · <a href="README.pl.md">Polski</a>
</p>

# leakguard — DevTools & Leak Guard for Claude Code

**Your AI builds the site. leakguard stops API keys and customer data from reaching the browser,
before the file is even written.**

AI coding agents write decent SQL and escape HTML. What they keep getting wrong is the stuff a
visitor with DevTools (F12) finds in five minutes:

- an OpenAI / Gemini key inside the JavaScript bundle (`VITE_…`, `NEXT_PUBLIC_…`);
- Supabase tables without RLS, or the `service_role` key in the browser;
- Firebase rules left at `allow read, write: if true`;
- `/api/orders/1043` returning **someone else's** order, name and email;
- the API sending whole user rows (`password_hash`, `phone`, `address`) to a page that shows a first name;
- JWTs signed with `supersecretkey`, prices taken from the client, `.env` and
  `.claude/settings.local.json` pushed to GitHub.

**leakguard** makes Claude Code avoid these while it builds, **blocks** the worst ones with hooks
before the file is written, and once the site runs it **attacks it like a normal user would**: two
canary accounts and a real attempt to read and change the other customer's data, through the API
and in a real browser.

## Quick check (zero install)

Scan any web project right now, nothing to install (Node 20+):

```bash
npx github:LUTEKal/leakguard scan
```

It scans the current folder (or `scan ./my-app`) and ends with a PASS/FAIL summary. Add
`--fix-prompt` to get a ready-to-paste prompt that tells your AI agent how to fix every finding.
Exit code: 2 = critical, 1 = high, 0 = nothing above medium, so it also works in CI.

## Install in Claude Code

Paste this into Claude Code:

```
/plugin marketplace add LUTEKal/leakguard
/plugin install leakguard@leakguard
```

Then start a new session. That's it: no npm packages, no API keys, no config.

Or paste `https://github.com/LUTEKal/leakguard` into Claude Code and say *"install this"*. The
instructions for Claude are [below](#for-claude-code-how-to-install-this-repository).

**Without the plugin system** (fallback):

```bash
git clone https://github.com/LUTEKal/leakguard.git
node leakguard/install.mjs              # the skill only
node leakguard/install.mjs --with-hook  # the skill + both hooks (backs up ~/.claude/settings.json first)
```

Remove it with `node leakguard/install.mjs --uninstall`, or `/plugin uninstall leakguard@leakguard`
for the plugin.

**Upgrading from f12-proof?** That was this project's old name. Run
`/plugin uninstall f12-proof@f12-proof`, then install leakguard as above. The fallback installer
removes the old `f12-proof` skill folder and moves its hooks to leakguard automatically.

## How it works

| | When | What it does |
|---|---|---|
| 📘 **Rules** | while Claude builds | Server-only secrets, per-record authorization, minimal API responses, RLS and Firebase rules, server-side prices, CSRF, CORS, headers, rate limits, SSRF and repo hygiene, with ready code patterns for Next.js, Vite, Supabase, Firebase, Express and PHP. |
| 🛑 **Secret Guard** (hook) | before every write or command | Denies the write *before* the damage: a key in client code or in `.env.example`, a secret behind a `VITE_`/`NEXT_PUBLIC_` prefix, `'keyboard cat'` and `\|\| 'fallback'` secrets, keys typed into shell commands, `git add .` with `.env` or a `.har` file, `npm publish` with `.env` or `.claude/`. |
| 🔍 **Scan Gate** (hook) | when Claude says "done" | Scans the files changed in this session. A CRITICAL or HIGH finding sends Claude back to fix it (or to explain a false positive). It blocks at most twice per finding, then only warns you, so it never loops. Old problems in untouched files never block. |
| 🕵️ **Canary Leak Test** | after the site runs, if you say yes | Creates two canary accounts (A and B) with fake data, then tries to get B's data anonymously and as A: bundles and source maps, exposed files, API replays (IDOR), Supabase/Firebase with the public key, weak or `alg: none` JWTs, CORS, login rate limits. |
| 🌐 **Real Browser Check** | part of the leak test | Your installed Chrome/Edge, headless, with an empty temporary profile: logs in as A, opens the pages and checks every response, WebSocket frame, localStorage key and cookie the browser received, plus tokens and emails sent to third parties. Or reads a HAR you exported from DevTools. |
| ✍️ **Write Tests** | opt-in, local or staging only | Can A change or delete B's records? Give itself `role: "admin"`? Order −1 items? Pay 0.01 for a 39.00 product? Does CSRF protection work? |

## What you see

The scanner on a typical AI-built Vite + Supabase + Express shop (real output, trimmed):

```
$ npx github:LUTEKal/leakguard scan my-shop --fix-prompt
files scanned: 13; client build output: dist
critical 8 | high 9 | medium 4 | low 0

[CRITICAL] VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundles it into the browser JS
  at: .env:1
  evidence: VITE_OPENAI_API_KEY=sk-pro...2Q (56 chars)
  fix: Rename without VITE_ and use it only in server code (API route / function). If this value was ever deployed, rotate it.
[CRITICAL] JWT verification accepts alg "none"
  at: server/index.js:5
  evidence: algorithms: ['HS256', 'none']
  fix: Allow only the algorithm you sign with, e.g. ['HS256'].
[HIGH] Public JSON file with personal data (2 records; fields: last_name, email, phone)
  at: public/customers.json
  fix: Move it out of the public folder and serve it through an authorized API.
...

╭────────────────────────────────────────────────────────────────────────╮
│ leakguard scan · my-shop · 13 files                                    │
│ FAIL   critical 8 · high 9 · medium 4 · low 0                          │
├────────────────────────────────────────────────────────────────────────┤
│ CRITICAL  VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundle… │
│           .env:1                                                       │
│ CRITICAL  VITE_SUPABASE_SERVICE_ROLE_KEY is a secret but its prefix V… │
│           .env:3                                                       │
│ CRITICAL  OpenAI-style secret key (sk-...) in files the browser downl… │
│           dist/assets/index.js:1                                       │
│ CRITICAL  Firebase rules allow access to everyone (if true)            │
│           firestore.rules:5                                            │
│ … and 17 more above                                                    │
├────────────────────────────────────────────────────────────────────────┤
│ Fix CRITICAL and HIGH first. The fix prompt for your AI is below.      │
╰────────────────────────────────────────────────────────────────────────╯

───── leakguard fix prompt: copy everything between the lines into your AI agent ─────
Fix the security problems that leakguard (a static scan) found in this project ("my-shop").
Rules for the fix:
- Fix every CRITICAL and HIGH finding. Fix MEDIUM ones too, unless one is intended; then say why in one sentence.
- Never print, log or paste real secret values. Move secrets to server-only environment variables in a gitignored .env
  and read them only in server code; the browser gets data through your own API route, never the key.
...
Findings:
1. [CRITICAL] VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundles it into the browser JS
   where: .env:1
   evidence (masked): VITE_OPENAI_API_KEY=sk-pro...2Q (56 chars)
...
```

Secrets, tokens and personal data are masked in every output, report and fix prompt, and the
summary box shows only the folder name, never your full path, so it's safe to screenshot. Only your
own canary values are printed in full.

When the site is running, Claude offers the leak test and ends with a report: what leaked, who
could get it (anyone, or any logged-in user), a masked proof, and the fix.

## Use the rules in Cursor, Codex and Windsurf

The same hard rules Claude Code gets, for your other AI editors:

```bash
npx github:LUTEKal/leakguard export-rules --cursor     # .cursor/rules/leakguard.mdc
npx github:LUTEKal/leakguard export-rules --codex      # AGENTS.md (OpenAI Codex and other agents)
npx github:LUTEKal/leakguard export-rules --windsurf   # .windsurfrules
npx github:LUTEKal/leakguard export-rules --all        # all three
```

In `AGENTS.md` and `.windsurfrules` it writes only a marked leakguard section and keeps the rest of
the file. Run it again to update. `--stdout` prints the rules instead of writing files.

## Is it safe to run?

- **Your own sites only.** The probe runs by itself only against `localhost`, `127.0.0.1`,
  `*.localhost` and `*.test`. Any other host needs `--confirm-owner`, which Claude adds only after
  you confirm in chat that the site is yours.
- **Read-only by default.** GET/HEAD/OPTIONS, one request at a time. It never follows links that may
  change state (`/logout`, `/delete`, `/pay`, …). The optional login rate-limit check sends at most 20
  requests.
- **Write tests are opt-in.** They need `--write-tests` and a separate yes, touch only the test
  records listed in the config, skip payment-like paths, send at most 40 requests, and on non-local
  hosts also need `--confirm-staging`. Never run them against production.
- **The browser has no access to your data.** An empty temporary profile: none of your passwords or
  cookies. It only follows links and submits the login form from the config.
- **Nothing sensitive in the output.** Keys, tokens, cookies and personal data are masked. HAR files
  contain session cookies: keep them in `.leakguard/` (gitignored) and delete them afterwards; the
  Secret Guard blocks committing them.
- **The hooks fail open.** If a hook itself crashes, your work is never blocked. Turn them off for a
  session with `LEAKGUARD_GUARD=off` (both) or `LEAKGUARD_GATE=off` (only the end-of-turn scan).

## FAQ

**Does it cost a lot of tokens?**
Roughly 200 tokens per conversation for the skill description. The rules (about 2k tokens) load
only when Claude works on a website. The hooks are plain Node scripts: they cost no tokens unless
they block something. The leak test is the expensive part, and it runs only when you say yes.

**Does it slow Claude down?**
Not noticeably. Each hook is a short Node script that runs in a fraction of a second; the scan gate
looks only at the files changed in the session.

**Will it get in the way outside web projects?**
Rarely. The guard reacts to secrets and web files only, so in a game or a desktop project you will
normally not notice it.

**Does it work on Windows, macOS and Linux?**
Yes. The hooks cover `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash` and `PowerShell`, and CI
runs the full test suite on all three systems.

**Does it send my code anywhere?**
No. Everything runs locally with Node's standard library: no dependencies, no telemetry, no API
calls. The leak test talks only to the site you point it at.

**Does it prove my site is secure?**
No. It's a floor, not a certificate: pattern-based checks miss things, and a clean result means
"nothing found in the places checked". For anything handling real money or sensitive data, also run
`/security-review` and get a professional test.

**How is this different from a security checklist or gitleaks?**
A checklist is text Claude can forget. Secret scanners catch keys after they're committed.
leakguard blocks the write before it happens, refuses to let Claude finish with a critical finding,
and then actively tries to get another customer's data the way a curious visitor would.

**I don't use Claude Code. Is it useful for me?**
Yes: `npx github:LUTEKal/leakguard scan` works on any project, and `export-rules` gives Cursor,
Codex and Windsurf the same rules. The hooks and the guided leak test are Claude Code features.

**Why was it called f12-proof?**
That was the first name. Same project, same author; the new name says what it does.

## Command line

```bash
npx github:LUTEKal/leakguard scan ./my-app --fix-prompt
npx github:LUTEKal/leakguard probe --base http://localhost:3000 --config .leakguard/probe.json
npx github:LUTEKal/leakguard probe --config .leakguard/probe.json --write-tests
npx github:LUTEKal/leakguard browser-check --config .leakguard/probe.json
npx github:LUTEKal/leakguard browser-check --har recording.har --config .leakguard/probe.json
npx github:LUTEKal/leakguard export-rules --all
```

From a clone, `node cli/leakguard.mjs <command>` does the same. `leakguard <command> --help` lists the
options. The config format and the full test procedure are in
[leak-test.md](skills/leakguard/references/leak-test.md).

## For Claude Code: how to install this repository

*If a user pasted this repository's link and asked you to install it, do this:*

1. Check `node --version` (20 or newer is required; the scripts have no dependencies).
2. **Preferred: install it as a plugin** (gives the skill and both hooks: Secret Guard and Scan Gate):
   ```
   claude plugin marketplace add LUTEKal/leakguard
   claude plugin install leakguard@leakguard
   ```
   If the `claude` command isn't available in your shell (for example in the desktop app), ask the
   user to type these two commands in the Claude Code message box instead:
   `/plugin marketplace add LUTEKal/leakguard` and then `/plugin install leakguard@leakguard`.
   If `f12-proof@f12-proof` is installed, it is the old name of this plugin: suggest
   `/plugin uninstall f12-proof@f12-proof` so the hooks don't run twice.
3. **Fallback without plugins:** clone it into a temporary folder (not into the user's project)
   and run the installer:
   ```
   git clone https://github.com/LUTEKal/leakguard.git <temp-dir>/leakguard
   node <temp-dir>/leakguard/install.mjs
   ```
   This copies the skill to `~/.claude/skills/leakguard`; the clone can be deleted afterwards.
   The hooks change the user's global `~/.claude/settings.json`, so **ask the user first**; if
   they agree, run `node <temp-dir>/leakguard/install.mjs --with-hook` (it backs up
   settings.json first). Don't use `--with-hook` if the plugin is already installed, or the hooks
   would run twice.
4. Tell the user to start a new Claude Code session, so the skill gets loaded.
5. Optional self-test: `node <temp-dir>/leakguard/tests/run-tests.mjs` (needs `git`; about a minute).

## Development

```bash
node tests/run-tests.mjs          # vulnerable + secure demo apps in a temp dir, 200+ checks, about a minute
node tests/run-tests.mjs --keep   # keep the generated demo apps for inspection
```

The live browser checks are skipped if no Chrome or Edge is installed. Fake secrets in the tests are
generated at runtime, so the repository holds no key-shaped strings (GitHub push protection stays
quiet). CI runs the tests on Linux and Windows with Node 20 and 22 and on macOS with Node 22, and
scans this repository with its own scanner.

Found a false positive or a leak it missed? [Open an issue](https://github.com/LUTEKal/leakguard/issues/new/choose)
(placeholders only, never real keys or customer data). Found a vulnerability in leakguard itself?
Report it privately, see [SECURITY.md](SECURITY.md).

## Why this exists

Every rule comes from public reports of agent-built apps leaking data: keys in frontend bundles,
Supabase `service_role` in the browser, open Firebase rules, `settings.local.json` committed to
GitHub and npm, IDOR across roles, weak JWT secrets and bypassable rate limits. Sources are listed in
[sources.md](skills/leakguard/references/sources.md).

## License

MIT, see [LICENSE](LICENSE).
