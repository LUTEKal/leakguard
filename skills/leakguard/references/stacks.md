# Stack-specific traps

## Which env vars reach the browser

| Tool | Bundled into client JS | Server-only |
|---|---|---|
| Vite (React, Vue, Svelte, Solid) | `VITE_*` | everything else; Vite has no server, so you need a backend or serverless function for secrets |
| Next.js | `NEXT_PUBLIC_*` | others, but only when read in server code (route handlers, server actions, RSC without `'use client'`) |
| Create React App | `REACT_APP_*` | none (CRA has no server) |
| Nuxt | `runtimeConfig.public.*`, `NUXT_PUBLIC_*` | `runtimeConfig.*` (non-public) |
| SvelteKit | `$env/*/public`, `PUBLIC_*` | `$env/static/private`, `$env/dynamic/private` |
| Astro | `PUBLIC_*` | others in server endpoints / SSR |
| Expo / React Native | `EXPO_PUBLIC_*`, and **everything in the app binary** | nothing: mobile apps are client code; use a backend |
| Gatsby | `GATSBY_*` | others at build time only |
| Flutter web/mobile | `--dart-define` values are in the compiled app | nothing |

## Next.js

- A file without `'use client'` in `app/` is server code, but anything it passes as props to a
  client component is serialized into the HTML. Pass display fields only.
- `pages/` router: whatever `getServerSideProps`/`getStaticProps` return lands in `__NEXT_DATA__`.
- Server Actions are public HTTP endpoints: check the session and ownership inside every action.
- Middleware is not enough as the only auth layer; check again in the route/action/data access.
  Keep Next.js patched (a 2025 advisory let one header skip middleware entirely).
- `productionBrowserSourceMaps` stays `false`.
- Image optimizer `remotePatterns`: list exact hosts, not `**`.

## Vite / SPA (React, Vue, Svelte)

- No server ⇒ no place for secrets. Add a backend (Express/Fastify/Hono), a serverless function
  (Vercel/Netlify/Cloudflare) or Supabase Edge Functions for anything with a private key.
- Route guards in the SPA are UX, not security; the API must enforce the same rules.
- Don't store JWTs in localStorage if you can use an HttpOnly cookie set by your backend.
- `build.sourcemap` is `false` by default; keep it that way for production deploys.

## Supabase

- Turn on RLS for every table in `public` (and any schema exposed in API settings), then add policies.
- Common gaps: a new table added later without RLS; `using (true)` copied from a tutorial;
  a `profiles` table readable by all because "it's just names" (it often has emails and phones);
  views without `security_invoker`; `security definer` functions without `auth.uid()` checks.
- Client: `createClient(url, anonOrPublishableKey)`. Server: a separate admin client with
  `SUPABASE_SERVICE_ROLE_KEY` / `sb_secret_…` from a variable **without** a public prefix.
- Storage: private buckets + `createSignedUrl` for invoices, avatars of minors, documents.
- Quick self-check with the public key (what any visitor can do):
  `curl "$SUPABASE_URL/rest/v1/<table>?select=*&limit=1" -H "apikey: $ANON" -H "Authorization: Bearer $ANON"`
  must return `[]` or an error for tables with personal data.

## Firebase

- Firestore, Realtime Database and Storage each have their own rules; test-mode rules expire into
  "deny all" or, worse, get extended with `if true`.
- Rules must check `request.auth.uid` against the document's owner field.
- Admin SDK service account JSON (`firebase-adminsdk-*.json`) is a secret: never in the repo or client.
- RTDB check: `curl "https://<db>.firebaseio.com/.json?shallow=true"` must answer "Permission denied".

## Express / Node backends

- `app.use(helmet())`, `app.disable('x-powered-by')`, `express.json({ limit: '100kb' })`.
- `app.set('trust proxy', 1)` only when behind exactly one known proxy; rate limiters then use `req.ip`.
- `cors({ origin: ['https://shop.example'], credentials: true })`, never `origin: true` with credentials.
- Sessions: `express-session` with a strong `secret` from env, `cookie: { httpOnly: true, secure: true, sameSite: 'lax' }`.
- Central auth middleware plus per-route ownership checks (rules.md section 3).

## PHP (plain, Laravel, WordPress)

- Keep `.env`, `composer.json`, `vendor/` and `storage/` outside the public web root
  (Laravel: point the web server at `public/`).
- `APP_DEBUG=false` in production (debug pages print env variables and stack traces).
- PDO prepared statements; `password_hash()` / `password_verify()`.
- WordPress: no backup files (`wp-config.php.bak`, `*.sql`) in the web root; disable the REST
  users endpoint if author emails/usernames shouldn't be public.

## Static sites (HTML + JS, no backend)

- Everything in the folder is public, including `.env`, `.git` and `data/*.json` if uploaded.
- Contact forms: use a form service or a serverless function; never put SMTP passwords or API
  keys in the page's JS.
- A "client area" without a backend cannot be private. Say so to the user.

## Mobile and desktop apps calling your API

The binary can be unpacked; treat it exactly like a public JS bundle. Same rules: keys on the
server, authorization on the server, minimal responses.
