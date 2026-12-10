// leakguard: shared detection rules used by scan.mjs, probe.mjs and secret-guard.mjs.
// Node 20+, no dependencies.
import { createHmac } from 'node:crypto';

// ---------- client-exposed environment variables ----------

export const CLIENT_ENV_PREFIXES = [
  'NEXT_PUBLIC_', 'VITE_', 'REACT_APP_', 'EXPO_PUBLIC_', 'NUXT_PUBLIC_', 'PUBLIC_',
  'GATSBY_', 'VUE_APP_', 'STORYBOOK_', 'SNOWPACK_PUBLIC_', 'REDWOOD_ENV_',
];

// Words that make a name secret even if it also looks "public".
const ALWAYS_SECRET = /(SECRET|PRIVATE|SERVICE_?ROLE|PASSWORD|PASSWD|(^|_)PWD($|_)|ADMIN_?KEY|MASTER_?KEY|SIGNING|DATABASE_?URL|DB_?URL|CONNECTION_?STRING|SMTP|WEBHOOK)/;
// Values that are public by design when their protection is configured.
const PUBLIC_BY_DESIGN = /(ANON_?KEY|PUBLISHABLE|PUBLIC_?KEY|SITE_?KEY|MEASUREMENT_?ID|FIREBASE|MAPS|MAPBOX|POSTHOG|SENTRY|DSN|(^|_)GA_|GTAG|GTM|RECAPTCHA|HCAPTCHA|TURNSTILE|STRIPE_?PK|(^|_)PK($|_)|APP_?ID|PROJECT_?ID|_URL$|_URI$|^URL$|DOMAIN|BUCKET|SENDER_?ID|HOST|REGION|CLIENT_?ID|ALGOLIA_?(APP|SEARCH)|SEARCH_?(ONLY_?)?KEY|VAPID_?PUBLIC|PUSHER_?(KEY|CLUSTER)|AMPLITUDE|MIXPANEL|SEGMENT|INTERCOM|CRISP|HOTJAR|PLAUSIBLE|UMAMI|CLARITY|PIXEL|VERSION|ENV$|MODE$|BASE_?PATH)/;
const LIKELY_SECRET = /(TOKEN|API_?KEY|ACCESS_?KEY|AUTH_?KEY|CREDENTIAL|BEARER)/;
const REVIEW_NAME = /(_KEY$|KEY_?ID$|^KEY$)/;
// Paid APIs without browser-safe keys: any key/token for them is a secret, whatever the rest of the name says.
const PAID_PROVIDER = /(OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_?AI|GENAI|VERTEX|PALM|GROQ|MISTRAL|COHERE|DEEPSEEK|PERPLEXITY|XAI|GROK|OPENROUTER|TOGETHER|FIREWORKS|REPLICATE|HUGGING_?FACE|(^|_)HF_|ELEVEN_?LABS|STABILITY|ASSEMBLY_?AI|DEEPGRAM|SENDGRID|MAILGUN|RESEND|POSTMARK|BREVO|MAILCHIMP|TWILIO|VONAGE|FIRECRAWL|SERP_?API|PINECONE|WEAVIATE|QDRANT)/;
const KEYISH = /(KEY|TOKEN|SECRET|AUTH|PASS)/;

/**
 * kind: 'secret' | 'public' | 'review' | 'plain'; strength: 'always' (name proves it) or 'likely'
 * (generic name such as API_KEY – could still be a public-by-design key).
 */
export function classifyEnvName(name) {
  const prefix = CLIENT_ENV_PREFIXES.find((p) => name.startsWith(p));
  if (!prefix) return { client: false };
  const rest = name.slice(prefix.length) || name;
  if (ALWAYS_SECRET.test(rest)) return { client: true, prefix, kind: 'secret', strength: 'always' };
  if (PAID_PROVIDER.test(rest) && KEYISH.test(rest)) return { client: true, prefix, kind: 'secret', strength: 'always' };
  if (PUBLIC_BY_DESIGN.test(rest)) return { client: true, prefix, kind: 'public' };
  if (LIKELY_SECRET.test(rest)) return { client: true, prefix, kind: 'secret', strength: 'likely' };
  if (REVIEW_NAME.test(rest)) return { client: true, prefix, kind: 'review' };
  return { client: true, prefix, kind: 'plain' };
}

/**
 * Judges one client-exposed env var with its value.
 * verdict: 'secret' (block), 'review' (probably a public-by-design key, verify restrictions), 'ok', or null (not client-exposed).
 */
export function assessClientEnv(name, value) {
  const c = classifyEnvName(name);
  if (!c.client) return null;
  const found = value ? findSecrets(value) : [];
  if (found.some((s) => s.kind === 'secret')) return { ...c, verdict: 'secret', reason: 'value' };
  if (c.kind === 'secret') {
    const publicValue = found.some((s) => s.kind === 'public' || s.id === 'google-api-key') || /^pk_(live|test)_/.test(value || '');
    if (c.strength === 'likely' && publicValue) return { ...c, verdict: 'review', reason: 'public-value' };
    return { ...c, verdict: 'secret', reason: 'name' };
  }
  if (c.kind === 'review' && value) return { ...c, verdict: 'review', reason: 'name' };
  return { ...c, verdict: 'ok' };
}

// Code that clearly configures a public-by-design SDK (Firebase, Maps, Supabase, Stripe.js, captcha).
const PUBLIC_SDK_CONTEXT = /(initializeApp|authDomain|firebaseConfig|getFirestore|createClient\(|supabase|loadStripe|publishableKey|google\.maps|@googlemaps|Loader\(|mapboxgl|recaptcha|turnstile|hcaptcha)/;

export function findClientEnvUsage(text) {
  const out = [];
  const re = /\b(?:import\.meta\.env|process\.env)\.([A-Z][A-Z0-9_]*)/g;
  for (const m of text.matchAll(re)) {
    const c = classifyEnvName(m[1]);
    if (!c.client) continue;
    let kind = c.kind;
    if (kind === 'secret' && c.strength === 'likely' && PUBLIC_SDK_CONTEXT.test(text.slice(Math.max(0, m.index - 400), m.index + 400))) kind = 'review';
    out.push({ name: m[1], kind, index: m.index });
  }
  return out;
}

/**
 * Minimal .gitignore / .npmignore matcher (enough for env/key files): returns true if the
 * relative path is ignored by the given file contents. Later rules win; "!" negates.
 */
export function ignoredBy(ignoreText, relPath) {
  const p = String(relPath).split('\\').join('/').replace(/^\.\//, '');
  const parts = p.split('/');
  let ignored = false;
  for (const raw of String(ignoreText || '').split(/\r?\n/)) {
    let line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const negate = line.startsWith('!');
    if (negate) line = line.slice(1);
    const anchored = line.startsWith('/') || line.slice(0, -1).includes('/');
    line = line.replace(/^\//, '').replace(/\/$/, '');
    const rx = new RegExp(`^${line.split('**').map((s) => s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')).join('.*')}$`);
    let hit;
    if (anchored) hit = rx.test(p) || parts.some((_, i) => rx.test(parts.slice(0, i + 1).join('/')));
    else hit = parts.some((seg) => rx.test(seg));
    if (hit) ignored = !negate;
  }
  return ignored;
}

export function parseEnv(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
    if (!m) return;
    let value = m[2].trim();
    if (/^["'`]/.test(value)) {
      const q = value[0];
      const end = value.indexOf(q, 1);
      value = end > 0 ? value.slice(1, end) : value.slice(1);
    } else {
      value = value.replace(/\s+#.*$/, '');
    }
    out.push({ name: m[1], value, line: i + 1 });
  });
  return out;
}

export function isEnvFile(basename) {
  return /^\.env(\..+)?$/i.test(basename) || /\.env$/i.test(basename);
}
export function isExampleFile(basename) {
  return /(example|sample|template|dist|defaults|schema)/i.test(basename);
}

/** Why a file must never be committed or published, or null. Accepts / or \ paths. */
export function sensitiveFileReason(file) {
  const p = String(file).split('\\').join('/');
  const b = p.split('/').pop();
  if (isEnvFile(b) && !isExampleFile(b)) return 'env file';
  if (/(^|\/)\.claude\/settings\.local\.json$/.test(p)) return 'Claude Code local settings (saved commands may contain secrets)';
  if (/\.(pem|key|p12|pfx|keystore|jks)$/i.test(b) && !/public/i.test(b)) return 'private key file';
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/.test(b)) return 'SSH private key';
  if (/(firebase-adminsdk|service[-_]?account).*\.json$/i.test(b) || /^credentials\.json$/i.test(b)) return 'cloud service account credentials';
  if (/^\.npmrc$/.test(b)) return '.npmrc (may contain an auth token)';
  if (/\.har$/i.test(b)) return 'HAR export (contains session cookies, tokens and personal data)';
  return null;
}

// ---------- secret value patterns ----------

const PLACEHOLDER = /(x{4,}|\*{3,}|\.{3}|…|<[^>]*>|\{\{|\$\{|\byour[_-]?|example|placeholder|dummy|fake|redacted|changeme|replace[_-]?me|insert[_-]?|todo|0{8,}|1234567890|abcdef(gh|12)|test[_-]?key[_-]?here)/i;
export function isPlaceholder(s) { return PLACEHOLDER.test(s); }

export function entropy(s) {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) || 0) + 1);
  let e = 0;
  for (const v of counts.values()) { const p = v / s.length; e -= p * Math.log2(p); }
  return e;
}

export const SECRET_RULES = [
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{24,}/g, minEntropy: 3.5 },
  { id: 'openai-style-key', label: 'OpenAI-style secret key (sk-...)', re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_-]{24,}/g, minEntropy: 3.5 },
  { id: 'stripe-secret-key', label: 'Stripe secret or restricted key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g, minEntropy: 3.0 },
  { id: 'stripe-webhook-secret', label: 'Stripe webhook signing secret', re: /\bwhsec_[A-Za-z0-9+/=]{20,}/g, minEntropy: 3.0 },
  { id: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g, minEntropy: 3.5 },
  { id: 'gitlab-token', label: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}/g, minEntropy: 3.5 },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g, minEntropy: 3.0 },
  { id: 'slack-webhook', label: 'Slack webhook URL', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{16,}/g },
  { id: 'discord-webhook', label: 'Discord webhook URL', re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{5,}\/[A-Za-z0-9_-]{20,}/g },
  { id: 'telegram-bot-token', label: 'Telegram bot token', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g },
  { id: 'sendgrid-key', label: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { id: 'huggingface-token', label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,}\b/g, minEntropy: 3.5 },
  { id: 'groq-key', label: 'Groq API key', re: /\bgsk_[A-Za-z0-9]{40,}\b/g, minEntropy: 3.5 },
  { id: 'replicate-token', label: 'Replicate API token', re: /\br8_[A-Za-z0-9]{30,}\b/g, minEntropy: 3.5 },
  { id: 'supabase-secret-key', label: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: 'private-key', label: 'Private key (PEM)', re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g, skipPlaceholder: true },
  { id: 'db-url-with-password', label: 'Database URL with password', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/[^\s:'"`@/]+:[^\s'"`@/]{3,}@[^\s'"`<>)]+/g },
];

const GOOGLE_KEY = /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g;
export const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const SB_PUBLISHABLE = /\bsb_publishable_[A-Za-z0-9_-]{20,}/g;

function b64urlDecode(s) {
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}
export function decodeJwt(token) {
  try {
    const [h, p] = token.split('.');
    return { header: JSON.parse(b64urlDecode(h)), payload: JSON.parse(b64urlDecode(p)) };
  } catch { return null; }
}

export function isLocalDbUrl(url) {
  return /@(localhost|127\.0\.0\.1|0\.0\.0\.0|db|database|postgres|mysql|mariadb|mongo|mongodb|redis|rabbitmq|host\.docker\.internal)(:\d+)?(\/|$)/i.test(url);
}

/**
 * Find secrets in text.
 * kind: 'secret' (never public), 'review' (depends on use), 'public' (public by design).
 */
export function findSecrets(text) {
  const out = [];
  const seen = new Set();
  const push = (f) => {
    const key = `${f.index}:${f.value}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(f);
  };
  for (const r of SECRET_RULES) {
    for (const m of text.matchAll(new RegExp(r.re.source, r.re.flags))) {
      const v = m[0];
      if (!r.skipPlaceholder && isPlaceholder(v)) continue;
      if (r.minEntropy && entropy(v) < r.minEntropy) continue;
      // random tokens mix digits and letters; CSS class names like "sk-skeleton-loader-wrapper" don't
      if (r.minEntropy && !(/\d/.test(v) && /[A-Za-z]/.test(v.slice(4)))) continue;
      if (r.id === 'db-url-with-password' && /:(password|pass|secret|changeme|\$\{|\$[A-Z_])/i.test(v) && isLocalDbUrl(v)) {
        push({ id: 'db-url-dev-default', label: 'Database URL with a default dev password', value: v, index: m.index, kind: 'review' });
        continue;
      }
      push({ id: r.id, label: r.label, value: v, index: m.index, kind: 'secret', local: r.id === 'db-url-with-password' && isLocalDbUrl(v) });
    }
  }
  for (const m of text.matchAll(GOOGLE_KEY)) {
    if (isPlaceholder(m[0])) continue;
    const around = text.slice(Math.max(0, m.index - 400), m.index + 400);
    const ai = /generativelanguage|gemini|vertex|aiplatform|palm|genai/i.test(around);
    push({ id: ai ? 'google-ai-key' : 'google-api-key', label: ai ? 'Google AI (Gemini/Vertex) API key' : 'Google API key (AIza...)', value: m[0], index: m.index, kind: ai ? 'secret' : 'review' });
  }
  for (const m of text.matchAll(JWT_RE)) {
    const d = decodeJwt(m[0]);
    if (!d || typeof d.payload !== 'object' || d.payload === null) continue;
    const role = d.payload.role;
    if (role === 'service_role') push({ id: 'supabase-service-role', label: 'Supabase service_role key (bypasses RLS)', value: m[0], index: m.index, kind: 'secret', jwt: d });
    else if (role === 'anon') push({ id: 'supabase-anon-key', label: 'Supabase anon key (public by design, needs RLS)', value: m[0], index: m.index, kind: 'public', jwt: d });
    else push({ id: 'hardcoded-jwt', label: 'Hardcoded JWT', value: m[0], index: m.index, kind: 'review', jwt: d });
  }
  for (const m of text.matchAll(SB_PUBLISHABLE)) {
    push({ id: 'supabase-publishable-key', label: 'Supabase publishable key (public by design, needs RLS)', value: m[0], index: m.index, kind: 'public' });
  }
  return out;
}

// ---------- weak / guessable signing secrets ----------

export const WEAK_SECRETS = [
  'supersecretkey', 'supersecret', 'supersecretjwt', 'super-secret-key', 'super_secret_key', 'super-secret',
  'secret', 'secretkey', 'secret-key', 'secret_key', 'secret123', 'mysecret', 'my-secret', 'my_secret',
  'mysecretkey', 'my-secret-key', 'my_secret_key', 'changeme', 'change-me', 'change_me', 'changethis',
  'change-this', 'your-secret-key', 'your_secret_key', 'yoursecretkey', 'your-jwt-secret', 'your_jwt_secret',
  'yourjwtsecret', 'jwtsecret', 'jwt-secret', 'jwt_secret', 'jwt_secret_key', 'jwt-secret-key', 'jwtkey',
  'keyboard cat', 's3cr3t', 'topsecret', 'top-secret', 'default', 'development', 'dev', 'dev-secret',
  'devsecret', 'test', 'test-secret', 'testsecret', 'password', 'password123', 'admin', 'admin123', '123456',
  '12345678', 'qwerty', 'letmein', 'mysecretpassword', 'secretpassword', 'appsecret', 'app-secret',
  'app_secret', 'session-secret', 'session_secret', 'sessionsecret', 'cookie-secret', 'cookiesecret',
  'shhhhh', 'shhh', 'abc123', 'token', 'key', 'private', 'hello', 'helloworld', 'nodejs', 'express',
  'your-256-bit-secret', 'a-string-secret-at-least-256-bits-long', 'secretsecretsecret', 'thisisasecret',
];
// Words too common as ordinary config values to flag when assigned (still tried when cracking JWTs).
const TOO_GENERIC = new Set(['test', 'dev', 'development', 'default', 'admin', 'password', 'key', 'token',
  'private', 'hello', 'helloworld', 'nodejs', 'express']);
const WEAK_SET = new Set(WEAK_SECRETS.filter((s) => !TOO_GENERIC.has(s)));

export function isWeakSecret(value) {
  const s = String(value).toLowerCase().trim();
  if (!s) return false;
  if (WEAK_SET.has(s)) return true;
  if (/^(your|my|the)[-_ ]?(jwt|session|app|api|cookie|super)?[-_ ]?(secret|key)/.test(s)) return true;
  if (/change[-_ ]?(me|this|it|in[-_ ]?prod)/.test(s)) return true;
  if (/^(super)?[-_]?secret[-_]?(jwt|key|token|password)?[-_]?\d*$/.test(s)) return true;
  return false;
}

const SECRET_NAME = /(secret|jwt|session[_-]?(key|secret)|signing|encryption|cookie[_-]?(key|secret)|hmac|app[_-]?key)/i;

export function findWeakSecretAssignments(text) {
  const out = [];
  const seen = new Set();
  const add = (id, name, value, index) => {
    const k = `${id}:${index}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ id, name, value, index });
  };
  const quoted = /(["']?)([A-Za-z_$][\w$.-]*)\1\s*(?::|=|=>)\s*["'`]([^"'`\n]{1,64})["'`]/g;
  for (const m of text.matchAll(quoted)) {
    if (SECRET_NAME.test(m[2]) && isWeakSecret(m[3])) add('weak-secret', m[2], m[3], m.index);
  }
  const envStyle = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["']?([^"'\s#]+)/gm;
  for (const m of text.matchAll(envStyle)) {
    if (SECRET_NAME.test(m[1]) && isWeakSecret(m[2])) add('weak-secret', m[1], m[2], m.index);
  }
  const fallback = /process\.env\.([A-Z0-9_]+)\s*(?:\|\||\?\?)\s*["'`]([^"'`\n]{1,64})["'`]/g;
  for (const m of text.matchAll(fallback)) {
    if (SECRET_NAME.test(m[1]) || /KEY|TOKEN|PASSWORD/.test(m[1])) add('secret-fallback-literal', m[1], m[2], m.index);
  }
  const jwtSign = /\bjwt\.sign\(\s*[^,()]+,\s*["'`]([^"'`\n]{1,128})["'`]/g;
  for (const m of text.matchAll(jwtSign)) add('jwt-literal-secret', 'jwt.sign', m[1], m.index);
  return out;
}

/** Returns the weak secret that signs this HS* JWT, or null. */
export function crackWeakJwt(token, extra = []) {
  const d = decodeJwt(token);
  if (!d) return null;
  const alg = String(d.header.alg || '').toUpperCase();
  const map = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' };
  if (!map[alg]) return null;
  const [h, p, sig] = token.split('.');
  const candidates = [...new Set([...extra, ...WEAK_SECRETS])];
  for (const secret of candidates) {
    const s = createHmac(map[alg], secret).update(`${h}.${p}`).digest('base64url');
    if (s === sig) return secret;
  }
  return null;
}

// ---------- personal data ----------

export const SENSITIVE_FIELD = /^(password|pass|passwd|pwd|password_?hash|hashed_?password|passwordhash|hash|salt|secret|client_?secret|token|access_?token|refresh_?token|id_?token|auth_?token|api_?key|apikey|private_?key|reset_?token|reset_?code|reset_?password_?token|verification_?token|otp|otp_?code|mfa_?secret|totp_?secret|two_?factor_?secret|ssn|pesel|iban|card_?number|cc_?number|cvv|cvc|pin|session_?id|service_?role)$/i;
export const STRONG_PII_FIELD = /^(e?_?mail|email_?address|mail|phone|phone_?number|mobile|tel|telephone|telefon|nr_?tel|address|address_?line_?\d?|street|street_?address|ulica|adres|zip|zip_?code|postal_?code|postcode|kod_?pocztowy|last_?name|surname|family_?name|nazwisko|full_?name|birth_?date|birthday|dob|date_?of_?birth|data_?urodzenia|national_?id|passport|id_?card|nr_?dowodu|ip_?address|last_?ip|nip|regon)$/i;
export const WEAK_PII_FIELD = /^(name|first_?name|given_?name|imie|imię|city|miasto|country|kraj|username|login|nick)$/i;

export const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g;
const GENERIC_EMAIL_DOMAIN = /(example\.(com|org|net)|\.example$|\.test$|\.invalid$|\.local$|localhost|w3\.org|schema\.org|sentry\.io|sentry-next\.wixpress\.com|wixpress\.com|domain\.com|email\.com|yourdomain|yoursite|company\.com|test\.com|mysite|acme\.)/i;
const FILE_TLD = /\.(png|jpe?g|gif|webp|svg|avif|css|js|mjs|map|json|woff2?|ttf|ico)$/i;

export function realLookingEmails(text) {
  const set = new Set();
  for (const m of String(text).matchAll(EMAIL_RE)) {
    const e = m[0].toLowerCase();
    const domain = e.split('@')[1];
    if (FILE_TLD.test(e) || GENERIC_EMAIL_DOMAIN.test(domain)) continue;
    if (/^(noreply|no-reply|info|kontakt|contact|hello|support|biuro|office|sales|sklep|shop|admin|webmaster|privacy|security|abuse|help|team)@/.test(e)) continue;
    set.add(e);
  }
  return [...set];
}

/** Walks JSON and reports which sensitive / personal fields appear and in how many records. */
export function analyzeJson(value) {
  const sensitive = new Set();
  const strong = new Set();
  const weak = new Set();
  let records = 0;
  const walk = (v, depth) => {
    if (depth > 10 || v === null) return;
    if (Array.isArray(v)) { for (const x of v.slice(0, 500)) walk(x, depth + 1); return; }
    if (typeof v !== 'object') return;
    let strongHere = false;
    for (const [k, val] of Object.entries(v)) {
      const hasValue = val !== null && val !== '' && val !== undefined;
      if (hasValue && SENSITIVE_FIELD.test(k) && typeof val !== 'object') sensitive.add(k);
      if (hasValue && STRONG_PII_FIELD.test(k) && typeof val !== 'object') { strong.add(k); strongHere = true; }
      if (hasValue && WEAK_PII_FIELD.test(k) && typeof val !== 'object') weak.add(k);
      walk(val, depth + 1);
    }
    if (strongHere) records++;
  };
  walk(value, 0);
  return { sensitive: [...sensitive], strong: [...strong], weak: [...weak], records };
}

// ---------- masking (never print real personal data or secrets in full) ----------

export function maskSecret(v) {
  const s = String(v);
  if (s.length <= 10) return `${s.slice(0, 2)}***`;
  return `${s.slice(0, 6)}...${s.slice(-2)} (${s.length} chars)`;
}

export function maskPII(v) {
  const s = String(v);
  if (/@/.test(s)) {
    const [u, d] = s.split('@');
    const parts = d.split('.');
    return `${u[0] || ''}***@${(parts[0] || '')[0] || ''}***.${parts.slice(1).join('.') || '?'}`;
  }
  if (/^[+\d\s()-]{7,}$/.test(s)) return `***${s.replace(/\D/g, '').slice(-2)}`;
  return s.split(/\s+/).map((w) => (w ? `${w[0]}***` : w)).join(' ');
}

/** Masks every secret, JWT, long random token and email inside a piece of code or text. */
export function redact(text) {
  let s = String(text);
  for (const x of findSecrets(s)) if (x.value && x.value.length >= 8) s = s.split(x.value).join(maskSecret(x.value));
  s = s.replace(/\beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}/g, (t) => maskSecret(t));
  s = s.replace(/[\w+=-]{32,}/g, (t) => (/\d/.test(t) && /[a-z]/i.test(t) && entropy(t) > 3.5 ? maskSecret(t) : t));
  s = s.replace(/[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}/gi, (e) => maskPII(e));
  return s;
}

export function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function snippet(text, index, len, radius = 40) {
  const start = Math.max(0, index - radius);
  const end = Math.min(text.length, index + len + radius);
  return text.slice(start, end).replace(/\s+/g, ' ');
}

// ---------- live testing safety (probe.mjs, browser-check.mjs) ----------

/** localhost, 127.x, ::1, *.localhost, *.test and private IPv4 ranges. */
export function isLocalHost(h) {
  const host = String(h).replace(/^\[|\]$/g, '');
  if (['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(host)) return true;
  if (host.endsWith('.localhost') || host.endsWith('.test')) return true;
  const m = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
  }
  return false;
}

// Never auto-request URLs that may change state, even with GET (badly built apps do that).
export const UNSAFE_PATH = /(^|[/_.-])(log-?out|sign-?out|delete|remove|destroy|drop|purge|wipe|truncate|reset|revoke|ban|block|deactivate|disable|cancel|unsubscribe|approve|reject|confirm|pay|charge|refund|checkout|transfer|send|notify|import|sync|seed|migrate|install|setup|cron|webhooks?|trigger|run|exec|upload|toggle|clear)([/_.-]|$)/i;
export const isSafePath = (u) => { try { return !UNSAFE_PATH.test(new URL(u).pathname); } catch { return false; } };
