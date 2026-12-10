# Rules with fixes

Each section: the mistake AI agents make, why it leaks, and the pattern to use instead.

## 1. Secrets and the client bundle

**Mistake:** `const openai = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true })`.
Vite, Next.js, CRA and similar tools copy every `VITE_*` / `NEXT_PUBLIC_*` / `REACT_APP_*` value
into the JavaScript file that every visitor downloads. Bots scrape bundles for keys within days.

**Pattern:** the browser calls your own endpoint; the endpoint holds the key.

```ts
// app/api/describe/route.ts (Next.js) – runs on the server only
export async function POST(req: Request) {
  const user = await requireUser(req);            // 401 if not logged in
  await rateLimit(`describe:${user.id}`, 20, '1h'); // cost cap per user
  const { imageUrl } = schema.parse(await req.json());
  const res = await fetch('https://api.openai.com/v1/responses', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: process.env.OPENAI_MODEL, input: buildPrompt(imageUrl) }),
  });
  return Response.json({ title: extractTitle(await res.json()) }); // only what the UI needs
}
```

For realtime/voice APIs, mint short-lived ephemeral tokens on the server instead of shipping the key.
Set a hard spending cap at the provider, not only a billing alert.

**Public by design** (fine in the browser **only** with their protection on):

| Key | Required protection |
|---|---|
| Supabase anon / `sb_publishable_` | RLS enabled + policies on every table (section 4) |
| Firebase web config (`apiKey: "AIza…"`) | Firestore/RTDB/Storage rules that check `request.auth` |
| Google Maps browser key | API restrictions (Maps only) + HTTP referrer restriction to your domain |
| Stripe `pk_live_` / `pk_test_` | none needed; never `sk_` or `rk_` |
| reCAPTCHA / hCaptcha / Turnstile site key | none needed; the secret key stays on the server |
| Analytics IDs (GA, PostHog, Plausible), Sentry DSN | scrub personal data before sending |

A Google `AIza…` key used for **Gemini / Vertex / other paid APIs** is a secret, not public.

**Naming:** keep secrets without client prefixes (`OPENAI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`).
If a variable must be public, its name should say so (`NEXT_PUBLIC_SUPABASE_ANON_KEY`).

## 2. What the API sends back (over-fetching)

**Mistake:** `res.json(await prisma.user.findMany())` or `supabase.from('orders').select('*')`
returned straight to the page. The UI shows a name; the Network tab shows `password_hash`,
`email`, `phone`, `address`, `reset_token`, `notes` – for everyone in the list.

**Pattern:** explicit field lists, separate public and private shapes.

```ts
const reviews = await prisma.review.findMany({
  where: { productId },
  select: { rating: true, text: true, createdAt: true, author: { select: { firstName: true } } },
});
// show "Anna K." instead of full names/emails for public lists
```

Also check: SSR props (`getServerSideProps`, RSC props passed to client components, Remix/Nuxt
loaders) are serialized into the HTML; pass only display fields. Never put customer lists in
`public/*.json`. Error responses must not echo SQL, stack traces or other users' records.

## 3. Authentication and authorization

**Mistakes seen in agent-built apps:**
- ownership checked only inside `if (user) { … }` – anonymous requests skip the check;
- the check exists for role `shopper` but other roles (`seller`, `staff`) see every order;
- admin pages hidden in React but `/api/admin/*` callable by any logged-in user;
- `jwt.decode()` used instead of `jwt.verify()`; tokens without expiry.

**Pattern:** deny by default, one helper, used on every route.

```ts
async function getOwnedOrder(req, orderId) {
  const user = await requireUser(req);                 // throws 401 when no valid session
  const order = await db.order.findUnique({ where: { id: orderId } });
  if (!order) throw httpError(404);
  const allowed = order.userId === user.id || user.roles.includes('admin');
  if (!allowed) throw httpError(404);                  // 404, not 403: don't confirm it exists
  return order;
}
```

- Every route that takes an ID loads the record **and** checks the relation to the current user.
- Random UUIDs make guessing harder but are **not** access control.
- Role checks happen on the server from the session, never from a client-sent `role` field.
- Mass assignment: build update objects from an allowlist (`{ name, avatarUrl }`), never spread `req.body`.
- Passwords: bcrypt/argon2, never returned; password reset tokens single-use, short expiry, hashed in DB.
- Sessions: `Set-Cookie: sid=…; HttpOnly; Secure; SameSite=Lax; Path=/` (Strict for admin panels).
- Cookie-based auth + state-changing requests (POST/PUT/PATCH/DELETE) ⇒ CSRF token or a strict
  `SameSite` policy plus an `Origin` header check.
- JWT secret: `node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"` → `.env`.
  Fail fast if it is missing: `if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET missing')`.

## 4. Databases the browser can reach

**Supabase:** the anon/publishable key is in every bundle by design; RLS is the only lock.

```sql
alter table public.orders enable row level security;
create policy "own orders: read"   on public.orders for select using (auth.uid() = user_id);
create policy "own orders: insert" on public.orders for insert with check (auth.uid() = user_id);
-- no update/delete policy => nobody can update/delete through the API
```

- Every table in an exposed schema: `enable row level security` **and** policies per operation.
- `using (true)` only for truly public data (products, published posts), never for people's data.
- `service_role` / `sb_secret_` only in server code (route handlers, Edge Functions, cron jobs).
- Views and RPC functions: views bypass RLS unless `security_invoker = true`; functions with
  `security definer` must check `auth.uid()` themselves.
- Storage buckets with customer files are private; serve them with signed URLs.

**Firebase:** never ship test-mode rules (`allow read, write: if true;` or a `request.time <` date).

```
match /orders/{orderId} {
  allow read: if request.auth != null && resource.data.userId == request.auth.uid;
  allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
}
```

## 5. Business logic

- Price, total, shipping, discount and stock are computed on the server from the database.
- Quantity: integer, `>= 1`, `<= sane max`; reject negative, zero, decimals, huge numbers.
- Coupons: single-use and per-user limits enforced on the server, atomically.
- Payment success only from a verified provider webhook (signature check), never from a redirect URL.
- Anything "free if X" (free shipping, trial) is re-checked on the server.

## 6. Input and output

- Validate request bodies with a schema (zod, valibot, joi, pydantic) before using them.
- Parameterized queries / ORM only; never build SQL from strings.
- Render user content as text. `dangerouslySetInnerHTML`, `v-html`, `innerHTML` only with
  DOMPurify. Treat LLM output as untrusted input too.
- Uploads: check type and size on the server, random file names, stored outside the web root or
  in a private bucket.

## 7. Browser hardening

Starting point (tune CSP to what the page really loads; test it in staging):

```
Content-Security-Policy: default-src 'self'; img-src 'self' data: https:; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://<project>.supabase.co; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

- Express: `helmet()`; Next.js: `headers()` in `next.config.js`; static hosts: `_headers` (Netlify,
  Cloudflare Pages) or `vercel.json`.
- CORS: list exact origins. `Access-Control-Allow-Origin: *` is fine only for truly public,
  cookie-less data. Never reflect the request `Origin` together with `Allow-Credentials: true`.
- Remove `X-Powered-By` (`app.disable('x-powered-by')`).

## 8. Abuse limits

- Rate-limit login, registration, password reset, OTP, contact/newsletter forms and any endpoint
  that costs money (AI, SMS, email).
- Key on the real client IP: with Express behind one proxy use `app.set('trust proxy', 1)` and
  `req.ip`; never read `X-Forwarded-For` yourself, because the client can set it freely.
- Lock or slow down an account after repeated failures; show the same message for "no such user"
  and "wrong password".

## 9. Server-side requests (SSRF)

Link previews, "import from URL", webhooks and image proxies fetch URLs chosen by the user. Allow
only `https`, resolve the host and refuse private, loopback and link-local addresses
(127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7), don't follow redirects to
such addresses, cap size and time. Prefer an allowlist of domains when the feature allows it.

## 10. Production build and errors

- Source maps: don't deploy them publicly (`build.sourcemap: false` in Vite,
  `productionBrowserSourceMaps: false` in Next.js), or upload them privately to your error tracker.
- Remove debug, seed, test and "temporary admin" routes; disable GraphQL introspection and
  Swagger UI in production unless intended.
- Generic error messages for users; details only in server logs.
- No `console.log` of tokens, passwords or customer data in client code; scrub them in Sentry etc.
- Don't serve the project folder as the web root (exposes `.env`, `.git`).

## 11. Repository and package hygiene

`.gitignore` minimum:

```
.env
.env.*
!.env.example
.claude/settings.local.json
*.pem
*.key
```

- `.env.example` contains obvious placeholders only (`OPENAI_API_KEY=sk-your-key-here`).
- Before `git commit`: `git diff --cached` and check what is staged. If a secret was ever
  committed or published, **rotate it** – deleting the file does not remove it from history or forks.
- npm: `"files": ["dist"]` in package.json, then `npm pack --dry-run` before `npm publish`.
- Claude Code: answering "Yes, don't ask again" saves the full command to
  `.claude/settings.local.json`. Commands must reference `$ENV_VARS`, never literal keys.

## 12. Personal data minimization

- Don't collect what the feature doesn't need (birth date, full address for a newsletter).
- Public surfaces (reviews, comments, leaderboards, "recent orders" widgets) show initials or
  nicknames, never emails or phone numbers.
- Logs and analytics: no raw emails, tokens or payment data.
