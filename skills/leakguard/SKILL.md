---
name: leakguard
description: Builds websites and web apps that do not leak secrets or customer data to anyone with browser DevTools (F12), and after the build offers a "normal user" leak test that tries to pull other customers' names, emails, orders and tokens. Use when creating, changing or reviewing any website, web app, API, backend, login or registration, admin panel, shop or checkout, contact form, database (Supabase, Firebase, Postgres, Prisma, MongoDB), API keys or .env setup, before a commit, npm publish or deploy, and when the user asks for a security test of their own site ("test bezpieczeństwa", "pentest", "co widać pod F12", "czy da się wyciągnąć dane klientów", "zabezpiecz stronę", "wyciek danych").
---

# leakguard: nothing secret reaches the browser

Everything the browser receives is public: HTML, JS bundles, source maps, every API response,
localStorage, cookies readable by JS. Assume every visitor opens F12 and replays your requests with
curl. Secrets live only on the server, and only the server decides who may see which record.
Talk to the user in their language. The skill's base directory is shown when it loads; scripts
are in `scripts/` there (Node 20+, no dependencies).

## Workflow for every web task

1. **Data map first** (3–6 lines in your plan): which sensitive data exists (names, emails, phones,
   addresses, orders, payments, tokens, API keys), who may see each piece, what is public by design.
2. **Build by the hard rules below.** When the task touches auth, a database, payments, AI APIs,
   uploads, headers or deployment, read [references/rules.md](references/rules.md) (fixes and code
   patterns) and [references/stacks.md](references/stacks.md) (Next.js, Vite, Supabase, Firebase,
   Express, PHP specifics).
3. **Before you say "done"**: build for production if the project has a build, then run
   `node <base>/scripts/scan.mjs <project-dir>` and fix every CRITICAL and HIGH. Exit code 2 =
   critical. Do not claim the site is secure because the scan is clean; say what was checked.
   With the hooks installed, the scan gate also runs this on the files you changed when you end
   your turn; if it sends you back, fix the findings or tell the user why one is a false positive.
4. **When the site runs, offer the leak test** (see below). Never run it without a yes.

## Hard rules (also for "quick prototypes" and demos)

1. No secret in anything the browser downloads. Paid or private keys (OpenAI, Anthropic, Gemini,
   Stripe `sk_`, SMTP, database URLs, Supabase `service_role`) never go into frontend code or into
   client-exposed env vars (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_`,
   `NUXT_PUBLIC_`). Call those APIs from a server route or function. Public-by-design keys are fine
   only with their protection on (list in rules.md).
2. The server checks access on every request: who is this, and may they touch **this** record
   (owner, tenant, role). Also for anonymous requests and for every role, not just one. Hiding a
   button or an `/admin` route in the UI protects nothing.
3. Send only the fields the screen shows: explicit `select`/DTO, never whole rows or ORM objects,
   never password hashes, tokens, internal notes or other people's emails, phones and addresses.
   This includes SSR payloads (`__NEXT_DATA__`, loaders, Nuxt payload) and static JSON in `public/`.
4. A database the browser talks to directly (Supabase, Firebase) needs row-level security or
   security rules on every table or collection, with explicit policies. Never test-mode rules.
5. The server computes prices, totals, discounts and stock, and validates quantities (integer,
   at least 1, sane maximum). It ignores client-sent `price`, `total`, `role`, `isAdmin`, `userId`.
6. Sessions: HttpOnly + Secure + SameSite cookies preferred; cookie auth needs CSRF protection on
   state-changing requests. No long-lived tokens or personal data in localStorage.
7. Signing secrets (JWT, sessions) come from env and are random (32+ bytes). Never `supersecretkey`,
   `secret`, `changeme`, and no `process.env.X || 'fallback'`. No default accounts such as
   `admin@example.com / password` outside a clearly marked local seed.
8. Security headers (CSP, HSTS, frame-ancestors, nosniff, Referrer-Policy) and a CORS allowlist,
   never `*` together with credentials. Rate-limit login, registration, password reset, contact
   forms and AI endpoints, keyed on the real client IP (don't trust a raw `X-Forwarded-For`).
9. Server-side fetches of user-supplied URLs go through an allowlist (SSRF).
10. Production: no public source maps, no debug, test or backdoor routes, generic error messages,
    no `console.log` of tokens or personal data.
11. Repo and package hygiene: `.env*`, `.claude/settings.local.json`, `*.pem` go in `.gitignore`;
    check `git diff --cached` before every commit; set `files` in package.json before `npm publish`.
12. Your own habits: write real keys only into a gitignored `.env`; never put a literal secret in a
    shell command (use `$ENV_VAR`), because approved commands get saved to
    `.claude/settings.local.json`; ask the user to paste keys into `.env` themselves, not into chat.

If the user knowingly wants to break a rule (a throwaway demo), say in one sentence what leaks and
to whom, follow their decision, and leave a `SECURITY-TODO:` comment at that spot.

## The "normal user" leak test

When the site works locally or on a staging URL the user owns, offer it in the user's language,
for example in Polish:

> Mogę teraz zrobić test bezpieczeństwa jako zwykły użytkownik: założę dwa testowe konta z
> fałszywymi danymi i spróbuję – bez logowania i z jednego konta – wyciągnąć dane drugiego
> (imiona, nazwiska, e-maile, zamówienia, tokeny), tak jak zrobiłby to ktoś z F12, także w
> prawdziwej przeglądarce. Testuję tylko Twoją stronę, niczego nie usuwam. Zrobić?

On yes, follow [references/leak-test.md](references/leak-test.md) exactly: scope and safety rules,
canary accounts, `scripts/probe.mjs`, `scripts/browser-check.mjs`, report, fixes, re-test.
The write tests (`probe.mjs --write-tests`: changing B's records, `role: "admin"`, CSRF, order
quantity and price) change test data: offer them separately, only for local or staging, and run
them only after a second yes.

## Scripts

- `scripts/scan.mjs <dir> [--json] [--out file] [--fix-prompt]` – static scan of source, build output,
  env files, SQL migrations, Firebase rules, git and npm hygiene; ends with a PASS/FAIL summary.
- `scripts/probe.mjs --base <url> [--config probe.json] [--out file]` – read-only black-box test
  as a visitor and as user A against user B. Only localhost or `*.test` unless `--confirm-owner`.
  `--write-tests` adds the write tests (non-local hosts also need `--confirm-staging`).
- `scripts/browser-check.mjs --base <url> --config probe.json` – headless Chrome/Edge logs in as A
  and checks every response, WebSocket frame, localStorage key and cookie; `--har <file>` reads a
  HAR the user exported from DevTools instead (for sites you can't log into yourself).
- `scripts/secret-guard.mjs` – PreToolUse hook installed with the plugin: blocks writing secrets
  into client code or example files, literal secrets in shell commands, and commits or publishes
  that include `.env` or Claude settings files. If it blocks you, fix the cause; don't work around it.
- `scripts/scan-gate.mjs` – Stop hook installed with the plugin: scans the files changed in this
  session when you end your turn (at most twice for the same findings, then it only warns).

- `scripts/export-rules.mjs --cursor|--codex|--windsurf|--all [--dir <project>]` – when the user also
  uses another AI editor: writes these rules to `.cursor/rules/leakguard.mdc`, `AGENTS.md` or `.windsurfrules`.

For a code-level review of server logic, also suggest the built-in `/security-review`.
