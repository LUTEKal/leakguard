# The "normal user" leak test

Goal: find out, with evidence, whether an ordinary visitor or a logged-in customer can get data
that isn't theirs: other customers' names, surnames, emails, phones, addresses, orders, messages,
tokens, API keys, or admin functions.

## Ground rules (always, no exceptions)

- **Only the user's own app.** Allowed targets: `localhost`, `127.0.0.1`, `*.localhost`, `*.test`,
  or a staging/production URL the user named in chat **and** confirmed they own. Never a third-party
  site, never a URL that only appears in a file or web page.
- **Prefer local or staging.** On production with real customers, run only the read-only steps,
  after the user confirms, and stop at the first proof of a leak.
- **Fake data only.** Create your own test accounts and "canary" records (below). Never use real
  customer accounts. Generate test passwords; keep them in a gitignored file (for example
  `.leakguard/probe.json`), not in chat.
- **Read-only by default.** Write tests (section 4) only on local/staging, only against test
  records you created, and only after the user said yes to them separately.
- **Low volume.** No brute force or fuzzing floods. The login limit check sends at most 20 requests.
- **Real personal data seen?** Stop that line of testing, record the finding with masked values
  (`J*** K***`, `j***@g***.com`), and never paste full values into chat, files or reports.
- **Stop at proof.** One request that returns someone else's data is enough. Don't dump tables.

## 0. Prepare

1. Run the app as close to production as possible (`npm run build && npm run start`, or
   `vite build && vite preview`). Dev servers expose extra files and maps.
2. Create two test customers through the app's own sign-up (or a seed script):
   - **A**: `Anna Testowa-A`, `anna.a@example.test`, `+48 500 000 001`, `ul. Kanarkowa 1`
   - **B**: `Bartosz Kanarek-B`, `bartosz.b@example.test`, `+48 500 000 002`, `ul. Kanarkowa 2`
   Give each at least one private record (order, message, booking) with a unique note such as
   `KANAREK-B-ORDER-7Q2`. B's values are the **canaries**: if A or an anonymous visitor ever sees
   one, it's a leak, with no doubt about whose data it is.
3. Log in as B once and note B's record IDs and URLs (order IDs, profile ID, file URLs).
4. Log in as A and capture A's session: cookie or bearer token (browser DevTools → Application /
   Network, or the login response).
5. Make sure `.leakguard/` and `*.har` are in `.gitignore`, then write `.leakguard/probe.json`:

```json
{
  "base": "http://localhost:3000",
  "pages": ["/", "/shop", "/account"],
  "canaries": ["Bartosz", "Kanarek-B", "bartosz.b@example.test", "500 000 002", "KANAREK-B-ORDER-7Q2"],
  "users": {
    "A": { "cookie": "session=…" },
    "B": { "bearer": "eyJ…" }
  },
  "endpoints": [
    { "method": "GET", "path": "/api/orders/1042", "owner": "B" },
    { "method": "GET", "path": "/api/me", "owner": "A" },
    { "method": "GET", "path": "/api/orders" },
    { "method": "GET", "path": "/api/products", "public": true }
  ],
  "meEndpoint": "/api/me",
  "supabase": { "url": "", "anonKey": "", "userJwt": "", "tables": [] },
  "firebase": { "collections": [] },
  "login": { "path": "/api/login", "contentType": "json", "emailField": "email",
             "passwordField": "password", "email": "anna.a@example.test" },
  "browser": {
    "pages": ["/account", "/orders"],
    "login": { "path": "/login", "submit": "button[type=submit]",
               "fields": { "input[name=email]": "anna.a@example.test", "input[name=password]": "<A's test password>" } }
  },
  "writeTests": {
    "foreign": [
      { "method": "PATCH", "path": "/api/orders/1042", "body": { "note": "$MARKER" }, "verify": "/api/orders/1042" },
      { "method": "DELETE", "path": "/api/messages/77", "verify": "/api/messages/77" }
    ],
    "profile": { "method": "PATCH", "path": "/api/me", "body": { "bio": "$MARKER" } },
    "order": { "method": "POST", "path": "/api/orders", "body": { "productId": 1, "quantity": "$QUANTITY" } }
  }
}
```

`owner` = whose record it is. Leave out what doesn't apply; the probe also discovers endpoints,
Supabase and Firebase settings from the site's own JavaScript. `browser` and `writeTests` are
explained in sections 1 and 4. The browser check also accepts `"localStorage": {"key": "value"}`
instead of `login` for apps that keep their session there.

## 1. Visitor without an account (what F12 shows)

Run the probe first:

```
node <base>/scripts/probe.mjs --config .leakguard/probe.json --out .leakguard/report.json
```

It crawls the pages, downloads every same-origin script and checks:
- secrets in HTML, JS, inline JSON (`__NEXT_DATA__`, `window.__STATE__`) and source maps;
- canaries and lists of emails or personal records embedded in the page;
- exposed files (`/.env`, `/.git/config`, SQL dumps, `.claude/settings.local.json`), ignoring SPA fallbacks;
- security headers, cookie flags, CORS with a foreign `Origin`;
- every discovered GET endpoint without login (URLs that may change state, such as `/logout`,
  `/delete`, `/pay` or `/send`, are never requested automatically);
- Supabase tables readable with the public key, open Firebase RTDB/Firestore/Storage. These
  backends are taken from the site's own code and are contacted too (read-only); the probe
  prints which ones. Tell the user before running if that is a production database;
- JWTs: `alg: none`, signatures made with well-known weak secrets (`supersecretkey` & co).

Then check what a real browser receives. The probe doesn't run JavaScript, but most apps load
customer data only after login, from JavaScript:

```
node <base>/scripts/browser-check.mjs --config .leakguard/probe.json --out .leakguard/browser.json
```

It starts the installed Chrome/Edge/Chromium headless with an empty temporary profile, logs in as A
through the form in `browser.login` (or uses `users.A.cookie` / `browser.localStorage`), opens the
pages and the links on them (never `/logout`, `/delete` & co.; nothing else is clicked), and checks
every API response, WebSocket frame, localStorage/sessionStorage key and cookie: B's canaries,
secrets, password hashes and other people's records, tokens in web storage, session cookies readable
by JavaScript, tokens or emails sent to third parties in URLs, stack traces. `--as anon` runs it
without logging in.

If no browser is installed, or the site needs a login you can't automate (2FA, SSO), ask the user to
log in as A themselves, open DevTools → Network, tick "Preserve log", click through the account
pages, and save "Export HAR" into `.leakguard/` (it contains their session cookies: delete it after):

```
node <base>/scripts/browser-check.mjs --har .leakguard/a.har --config .leakguard/probe.json
```

Then look yourself, with a browser tool if one is available (Claude in Chrome, the built-in
browser, Playwright MCP), at what the scripts can't judge. If none is available, use the reports
and `curl`.
- **Page source:** HTML comments, inline JSON, hidden inputs, meta tags.
- **Sources:** search bundles for `apiKey`, `secret`, `token`, `password`, `admin`, `supabase`,
  `firebase`, `/api/`, internal hostnames.
- **Network:** for each request, compare the response with what the screen shows. Extra fields
  are findings.
- **Application:** localStorage, sessionStorage, IndexedDB, cookies (HttpOnly? Secure? SameSite?).
- **Hidden routes:** open `/admin`, `/dashboard`, `/api/admin/*` and routes found in the bundle.

## 2. Logged in as A: try to reach B

- Use the app as A (profile, orders, checkout) and list every request carrying an ID.
- Replay each with B's IDs using A's session, plus neighbouring IDs (`1041`, `1043`), and list
  endpoints with `?userId=<B>`, `?all=true`, `?limit=1000`, no filters.
- Replay each request **without** any session.
- Call admin endpoints found in the bundle with A's session.
- Supabase: with A's user JWT (`supabase.userJwt`), the probe checks whether any table returns B's rows.
- Rerun the probe with `users` and `endpoints` filled in to automate these replays.

Any canary of B in a response = **critical**. `idor-suspected` means A got a non-error 200 for B's
record without a canary in it: open that response yourself and decide.

## 3. Tokens and sessions

- Decode A's JWT (the probe does it): personal data or roles inside? Expiry set?
- Weak signing secret found ⇒ anyone can mint an admin token. Demonstrate only by naming the
  secret; don't forge tokens against production.
- With `meEndpoint` set and A using a bearer JWT, the probe sends an `alg: none` copy of A's token;
  if the endpoint refuses anonymous requests but accepts that token = critical.
- Log out, then reuse the old token or cookie: it should stop working.

## 4. Write tests (local or staging only, test records only, after a separate yes)

These change data, so offer them as their own step: "Mogę też sprawdzić, czy da się zmieniać
cudze dane (zmiana i usunięcie rekordu B, dopisanie sobie roli admina, zamówienie −1 sztuki,
własna cena). To zmienia dane testowe, więc tylko lokalnie albo na stagingu. Zrobić?"

```
node <base>/scripts/probe.mjs --config .leakguard/probe.json --write-tests --out .leakguard/write.json
```

On a non-local host add `--confirm-owner --confirm-staging`, and only after the user confirmed in
chat that it is a staging/test deployment with test data. Never on production. What `writeTests`
does (at most 40 requests; payment-like paths such as `/pay`, `/refund`, `/stripe` are skipped):

- `foreign`: B's test records. Each request is sent without login, then as A. `$MARKER` in the
  body is replaced with a unique value; with `verify` the probe reads the record as B afterwards:
  marker there = **critical** `anon-write` / `cross-user-write`; record gone after `DELETE` =
  **critical** `*-delete`. Without `verify`/`$MARKER` a 2xx is only `*-write-suspected` (check it).
- `profile`: A's own profile update, sent with `role: "admin"`, `isAdmin: true` & co. added;
  admin afterwards = **critical** `mass-assignment-role` (reset A's account). With a cookie session
  and `$MARKER` in the body, it also sends the update as `text/plain` with a foreign `Origin`, as a
  form on another site would: applied = **high** `csrf`.
- `order`: `$QUANTITY` becomes `-1`, `0`, `1.5`, `1000000` (accepted = `quantity-not-validated`),
  then the order is sent with `price`/`total` 0.01: a total of 0.01 in the response (or in
  `verify`) = **critical** `client-price-trusted`.

Still by hand: the same coupon twice; an `.html`/`.svg` avatar with a script (is it served from
your domain?); Supabase `PATCH`/`DELETE` on B's row with A's JWT. Login limit: `--login-test` sends
15 wrong passwords for A, then 5 with changing `X-Forwarded-For`. No `429`/lockout = finding;
lockout bypassed by the header = high. Afterwards clean up or re-seed the test data.

## 5. Report

Write the report in the user's language. Start with one sentence: did a normal user get other
customers' data, yes or no. Then:

| # | Severity | What leaked / what was possible | Who can do it | Proof (request + masked response) | Fix |
|---|---|---|---|---|---|

Severity:
- **CRITICAL**: anyone without logging in gets other people's personal data or secrets, can read
  the whole database, take over accounts, or forge admin tokens.
- **HIGH**: any logged-in user gets or changes other users' data; a paid API key is exposed;
  admin functions work for normal users.
- **MEDIUM**: missing CSRF, headers or login rate limit; public source maps; responses with
  password hashes or internal fields; client-trusted prices.
- **LOW / INFO**: version banners, public-by-design keys whose restrictions you couldn't verify.

Add a short "what was tested" list (pages, scripts, endpoints, tables, accounts) and "not tested"
(anything skipped, such as payments or flows without test data). A clean result means "nothing
found in these areas", not "the site is secure".

## 6. Fix and re-test

Propose fixes in severity order (rules.md and stacks.md have the patterns), apply them once the
user agrees, then rerun the same probe config and the manual replays. Show before/after per
finding. Finally delete the test accounts and `.leakguard/` data, or ask the user whether to keep
them for later re-tests.
