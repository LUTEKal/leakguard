# Security policy

leakguard runs as hooks inside Claude Code, reads your project files and can start a local
browser, so a bug in it matters. Thank you for reporting problems responsibly.

## Report a vulnerability in leakguard itself – privately

Use **GitHub Security Advisories**, never a public issue:

**Security tab → Report a vulnerability**
https://github.com/LUTEKal/leakguard/security/advisories/new

Only the maintainer and you can see the report. Examples of what belongs there:

- a hook (`secret-guard`, `scan-gate`) that can be made to run unintended commands or to let a
  secret through by a crafted file name, path or tool input;
- a scanned project that can make the scanner or the CLI execute its code;
- `probe.mjs` or `browser-check.mjs` sending requests outside the target site or changing data
  without `--write-tests`;
- leakguard printing an unmasked secret, token, cookie or personal data in its output or reports.

Please include the version or commit, the steps to reproduce (with fake data), what happened and
what you expected. You will get an answer in the advisory; once a fix is released, the advisory
can be published with credit to you if you want.

## Never paste real secrets or customer data – anywhere in this repository

Do **not** put any of these into issues, pull requests, discussions or advisories:

- real API keys, tokens, passwords, session cookies or `.env` contents;
- real customer data (names, emails, phones, addresses, orders);
- `.har` files (DevTools exports contain session cookies and tokens) and leakguard reports from
  real sites.

Replace values with placeholders such as `sk-...REDACTED` or `user@example.test`. If you pasted a
real key by mistake, rotate it at the provider first, then edit the post. Deleting the post does
not make the key safe again, because public pages get copied and indexed quickly.

## Not a vulnerability

- A secret or leak that leakguard **missed** in your own project, or a **false positive**: open a
  normal issue with the "False positive or missed leak" template and a minimal example with
  placeholders.
- Findings in sites you don't own: leakguard is for testing your own sites only.

## Supported versions

Only the latest release on the default branch is supported.
