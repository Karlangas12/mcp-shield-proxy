# Contributing to mcp-shield-proxy

Thanks for considering a contribution. This is a security tool, so the bar for
changes is deliberately high — but the two most valuable contributions are also
the easiest to make: **a new attack pattern with a test that reproduces it**, and
**a false-positive report**. A detector that cries wolf trains people to ignore
it, which is worse than not having it.

## Requirements

- **Node.js ≥ 20** (the CI matrix runs 20 and 22).
- npm (the repo uses `package-lock.json`; use `npm ci` for reproducible installs).

## Getting started

```bash
git clone https://github.com/carlosfuentesdev/mcp-shield-proxy.git
cd mcp-shield-proxy
npm ci
npm test
```

## Before you open a pull request

Run the full quality gate locally — the same one CI runs:

```bash
npm run typecheck   # strict TypeScript, no errors allowed
npm test            # the whole suite must stay green
npm run build       # must compile cleanly
```

## Ground rules

- **Strict TypeScript, no exceptions.** `noUncheckedIndexedAccess`,
  `exactOptionalPropertyTypes` and `noUnusedLocals` are on. An array index is
  `T | undefined`; handle it.
- **Every new feature or bug fix ships with tests.** A change to a detector or an
  injection pattern must come with a test case — ideally one that reproduces a
  **real** attack, not a synthetic string.
- **No heavy dependencies.** The runtime has exactly two (`zod`, `yaml`). Adding a
  third needs a strong justification in the PR description.
- **Don't weaken the security invariants.** Credentials are compared in constant
  time, secrets are never persisted in clear, the audit chain is verifiable.
  If your change touches any of these, call it out explicitly.

## Commit style

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` a new filter, transport, or sanitization rule
- `fix:` a bug fix or a regex correction
- `perf:` a performance improvement
- `docs:` documentation only
- `test:` tests only
- `chore:` tooling, CI, dependencies

Example: `feat(injection): detect base64-encoded instruction overrides`

## Reporting security vulnerabilities

**Do not open a public issue for a vulnerability.** See
[SECURITY.md](SECURITY.md) for private disclosure.
