# Why these rules: public cases

Each rule in this skill comes from a reported failure in agent-built apps. Summaries are short
paraphrases; follow the links for the full reports.

| Case | What went wrong | Rule |
|---|---|---|
| [claude-code#52008](https://github.com/anthropics/claude-code/issues/52008) | AI API keys in `VITE_*` variables ended up in the JS bundle and were scraped and abused within days | hard rule 1, guard: client env prefixes |
| [claude-code#40746](https://github.com/anthropics/claude-code/issues/40746) | agent suggested a public-prefixed Maps key and asked for the key in chat; the thread includes a sample PreToolUse secret hook | public-by-design keys need restrictions; rule 12; the hook idea |
| [claude-code#2142](https://github.com/anthropics/claude-code/issues/2142) | real credentials committed and pushed despite a long CLAUDE.md telling the agent never to commit keys | rules alone are not enough → hook + commit check |
| [Ars Technica on Apiiro research](https://arstechnica.com/ai/2026/11/claude-code-settings-files-expose-thousands-of-secrets-on-github/) | "don't ask again" stores full commands in `.claude/settings.local.json`; many public repos contain such files with secrets | rule 11–12, guard: literal secrets in commands, commit check |
| [TechTalks on Lakera research](https://bdtechtalks.com/2026/04/27/claude-code-api-token-leak/) | the same settings file shipped inside npm packages, some with live credentials | `files` allowlist, guard: `npm publish` check |
| [Towards AI](https://pub.towardsai.net/claude-code-left-6-security-holes-in-my-front-end-one-was-my-api-key-19f62b92d298) | a small community app called an AI API directly from the browser; the key was visible in DevTools | hard rule 1 |
| [askfairy: Supabase service_role](https://www.askfairy.com/resources/how-to-avoid-supabase-service-role-key-client-side) | `service_role` placed in a public env var bypasses all RLS | rules.md §4 |
| [Wiz: Moltbook](https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys) | public Supabase key + missing RLS exposed the whole database (tokens, emails, private messages); fixes took several rounds, table by table | hard rule 4, probe: Supabase table check |
| [Escape: vibe-coded apps](https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/) | scan of thousands of public AI-built apps: many exposed secrets and personal data, mostly without login | leak test, anonymous replay |
| [Invicti: 20k generated apps](https://www.invicti.com/blog/security-labs/security-issues-in-vibe-coded-web-apps-analyzed) | models reuse the same signing secrets (`supersecretkey` & co.) and default accounts; forged admin JWT swapped in localStorage | hard rule 7, probe: weak JWT check |
| [Tenzai: Bad Vibes](https://www.tenzai.com/blog/bad-vibes-comparing-the-secure-coding-capabilities-of-popular-coding-agents) | agents avoid SQLi/XSS but miss authorization (anonymous path skipping the owner check, role-specific checks), business logic (negative quantities/prices) and unrequested protections (headers, CSRF, rate limits, one limit bypassable via `X-Forwarded-For`) | hard rules 2, 5, 8; probe: IDOR, rate-limit bypass |
| [boxed-dev/vibe-coding-security](https://github.com/boxed-dev/vibe-coding-security) | community checklist for AI-built apps | cross-check of coverage |
