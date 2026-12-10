# Security policy

f12-proof runs as hooks inside Claude Code and starts a local browser, so bugs in it matter.

## Reporting a vulnerability

Please **don't open a public issue** for a vulnerability in f12-proof itself (for example a way to
make a hook run unintended commands, a way for a scanned project to execute code, or a probe that
sends requests it shouldn't). Use GitHub's private reporting instead:

**Security tab → Report a vulnerability**
(https://github.com/LUTEKal/f12-proof/security/advisories/new)

Include the version or commit, the steps to reproduce, and what you expected to happen.

## Not a vulnerability

- A secret or a leak that f12-proof **missed** in your own project, or a **false positive**: please
  open a normal issue. Never paste real keys or real customer data into it.
- Findings in third-party sites: f12-proof is meant for your own sites only.

## Supported versions

Only the latest commit on the default branch is supported.
