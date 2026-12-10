<p align="center">
  <img src=".github/assets/banner.png" alt="f12-proof: a Claude Code plugin that stops AI-built websites from leaking API keys and customer data" width="100%">
</p>

<p align="center">
  <a href="https://github.com/LUTEKal/f12-proof/actions/workflows/test.yml"><img src="https://github.com/LUTEKal/f12-proof/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A520-339933" alt="Node 20+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies">
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-D97757" alt="Claude Code plugin">
</p>

<p align="center">
  <b>English</b> · <a href="README.pl.md">Polski</a>
</p>

# f12-proof

**Claude Code builds the site. Nobody gets your API keys or your customers' data by pressing F12.**

AI coding agents write decent SQL and escape HTML. What they keep getting wrong is the stuff a
visitor with DevTools finds in five minutes:

- an OpenAI / Gemini key inside the JavaScript bundle (`VITE_…`, `NEXT_PUBLIC_…`);
- Supabase tables without RLS, or the `service_role` key in the browser;
- Firebase rules left at `allow read, write: if true`;
- `/api/orders/1043` returning **someone else's** order, name and email;
- the API sending whole user rows (`password_hash`, `phone`, `address`) to a page that shows a first name;
- JWTs signed with `supersecretkey`, prices taken from the client, `.env` and
  `.claude/settings.local.json` pushed to GitHub.

**f12-proof** makes Claude Code avoid these while it builds, **blocks** the worst ones with hooks, and
once the site runs it **attacks it like a normal user would**: two canary accounts, and a real
attempt to read and change the other customer's data, both through the API and in a real browser.

## Install

Paste this into Claude Code:

```
/plugin marketplace add LUTEKal/f12-proof
/plugin install f12-proof@f12-proof
```

Then start a new session. That's it: no npm packages, no API keys, no config.

Or just paste `https://github.com/LUTEKal/f12-proof` into Claude Code and say *"install this"*.
The instructions for Claude are [below](#for-claude-code-how-to-install-this-repository).

## How it works

| | When | What it does |
|---|---|---|
| 📘 **Rules** | while Claude builds | Server-only secrets, per-record authorization, minimal API responses, RLS and Firebase rules, server-side prices, CSRF, CORS, headers, rate limits, SSRF, repo hygiene, with ready code patterns for Next.js, Vite, Supabase, Firebase, Express and PHP. |
| 🛑 **Secret guard** (hook) | before every write or command | Denies the write *before* the damage: a key in client code or in `.env.example`, a secret behind a `VITE_`/`NEXT_PUBLIC_` prefix, `'keyboard cat'` and `\|\| 'fallback'` secrets, keys typed into shell commands, `git add .` with `.env`, `npm publish` with `.env` or `.claude/`. |
| 🔍 **Scan gate** (hook) | when Claude says "done" | Scans the files changed in this session. A CRITICAL or HIGH finding sends Claude back to fix it (or to explain a false positive). It blocks at most twice per finding, then only warns you, so it never loops. Old problems in untouched files never block. |
| 🕵️ **"Normal user" leak test** | after the site runs, if you say yes | Creates two canary accounts (A and B) with fake data, then tries to get B's data anonymously and as A: bundles and source maps, exposed files, API replays (IDOR), Supabase/Firebase with the public key, weak or `alg: none` JWTs, CORS, login rate limits. |
| 🌐 **Real browser check** | part of the leak test | Your installed Chrome/Edge, headless, with an empty temporary profile: logs in as A, opens the pages and checks every response, WebSocket frame, localStorage key and cookie the browser received, plus tokens and emails sent to third parties. Or reads a HAR you exported from DevTools. |
| ✍️ **Write tests** | opt-in, local or staging only | Can A change or delete B's records? Give itself `role: "admin"`? Order −1 items? Pay 0.01 for a 39.00 product? Does CSRF work? |

## What you see

The static scanner on a typical AI-built Vite + Supabase + Express app (real output, trimmed):

```
f12-proof scan: ./my-shop
files scanned: 13; client build output: dist
critical 8 | high 9 | medium 4 | low 0

[CRITICAL] VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundles it into the browser JS
  at: .env:1
  evidence: VITE_OPENAI_API_KEY=sk-pro...5S (56 chars)
  fix: Rename without VITE_ and use it only in server code (API route / function). If this value was ever deployed, rotate it.
[CRITICAL] Firebase rules allow access to everyone (if true)
  at: firestore.rules:5
  fix: Check request.auth.uid against the document owner.
[CRITICAL] JWT verification accepts alg "none"
  at: server/index.js:5
  fix: Allow only the algorithm you sign with, e.g. ['HS256'].
[HIGH] Public JSON file with personal data (2 records; fields: last_name, email, phone)
  at: public/customers.json
  fix: Move it out of the public folder and serve it through an authorized API.
[HIGH] CORS reflects any origin with credentials – any website can read your users' data
  at: server/index.js:3
  fix: List exact origins: cors({ origin: ['https://your-site'], credentials: true }).
```

Secrets and real personal data are masked in the output. Only your own canary values are printed
in full.

When the site is running, Claude offers the leak test and ends with a report: what leaked, who
could get it (anyone, or any logged-in user), a masked proof, and the fix.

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
- **The hooks fail open.** If a hook itself crashes, your work is never blocked. Turn them off with
  `F12_PROOF_GUARD=off` (both) or `F12_PROOF_GATE=off` (only the end-of-turn scan).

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

**Does it prove my site is secure?**
No. It's a floor, not a certificate: pattern-based checks miss things, and a clean result means
"nothing found in the places checked". For anything handling real money or sensitive data, also run
`/security-review` and get a professional test.

**How is this different from a security checklist or gitleaks?**
A checklist is text Claude can forget. Secret scanners catch keys after they're committed. f12-proof
blocks the write before it happens, refuses to let Claude finish with a critical finding, and then
actively tries to get another customer's data the way a curious visitor would.

## Manual use

```
node skills/f12-proof/scripts/scan.mjs ./my-app
node skills/f12-proof/scripts/probe.mjs --base http://localhost:3000 --config .f12-proof/probe.json
node skills/f12-proof/scripts/probe.mjs --config .f12-proof/probe.json --write-tests
node skills/f12-proof/scripts/browser-check.mjs --config .f12-proof/probe.json
node skills/f12-proof/scripts/browser-check.mjs --har recording.har --config .f12-proof/probe.json
```

The config format and the full test procedure are in
[leak-test.md](skills/f12-proof/references/leak-test.md). HAR files contain session cookies: keep
them in `.f12-proof/` and delete them afterwards.

**Without the plugin system:** `git clone https://github.com/LUTEKal/f12-proof.git`, then
`node f12-proof/install.mjs` (skill only) or `node f12-proof/install.mjs --with-hook` (skill + both
hooks, backs up `~/.claude/settings.json` first). Remove with `--uninstall`, or
`/plugin uninstall f12-proof@f12-proof` for the plugin.

## For Claude Code: how to install this repository

*If a user pasted this repository's link and asked you to install it, do this:*

1. Check `node --version` (20 or newer is required; the scripts have no dependencies).
2. **Preferred: install it as a plugin** (gives the skill and both hooks: secret guard and scan gate):
   ```
   claude plugin marketplace add LUTEKal/f12-proof
   claude plugin install f12-proof@f12-proof
   ```
   If the `claude` command isn't available in your shell (for example in the desktop app), ask the
   user to type these two commands in the Claude Code message box instead:
   `/plugin marketplace add LUTEKal/f12-proof` and then `/plugin install f12-proof@f12-proof`.
3. **Fallback without plugins:** clone it into a temporary folder (not into the user's project)
   and run the installer:
   ```
   git clone https://github.com/LUTEKal/f12-proof.git <temp-dir>/f12-proof
   node <temp-dir>/f12-proof/install.mjs
   ```
   This copies the skill to `~/.claude/skills/f12-proof`; the clone can be deleted afterwards.
   The hooks change the user's global `~/.claude/settings.json`, so **ask the user first**; if
   they agree, run `node <temp-dir>/f12-proof/install.mjs --with-hook` (it backs up
   settings.json first). Don't use `--with-hook` if the plugin is already installed, or the hooks
   would run twice.
4. Tell the user to start a new Claude Code session, so the skill gets loaded.
5. Optional self-test: `node <temp-dir>/f12-proof/tests/run-tests.mjs` (needs `git`; under a minute).

## Development

```
node tests/run-tests.mjs          # vulnerable + secure demo apps in a temp dir, 180+ checks, about a minute
node tests/run-tests.mjs --keep   # keep the generated demo apps for inspection
```

The live browser checks are skipped if no Chrome or Edge is installed. Fake secrets in the tests are
generated at runtime, so the repository holds no key-shaped strings (GitHub push protection stays
quiet). CI runs the tests on Linux and Windows with Node 20 and 22, and on macOS with Node 22, and scans this repository
with its own scanner.

Found a false positive or a leak it missed? [Open an issue](https://github.com/LUTEKal/f12-proof/issues/new/choose).
Found a vulnerability in f12-proof itself? See [SECURITY.md](SECURITY.md).

## Why this exists

Every rule comes from public reports of agent-built apps leaking data: keys in frontend bundles,
Supabase `service_role` in the browser, open Firebase rules, `settings.local.json` committed to
GitHub and npm, IDOR across roles, weak JWT secrets and bypassable rate limits. Sources are listed in
[sources.md](skills/f12-proof/references/sources.md).

## License

MIT, see [LICENSE](LICENSE).
