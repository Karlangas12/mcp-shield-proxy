# Security Policy

## Supported versions

`mcp-shield-proxy` is pre-1.0. Security fixes are applied to the latest published
release. Pin a version if you need stability, and watch releases for advisories.

| Version | Supported |
| --- | --- |
| Latest `0.x` | ✅ |
| Older `0.x` | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security vulnerability.** Public
disclosure before a fix puts every user at risk.

Report privately through **GitHub's private vulnerability reporting**:

1. Go to the [**Security** tab](https://github.com/carlosfuentesdev/mcp-shield-proxy/security)
   of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version, and a reproduction if you have one.

This keeps the report private between you and the maintainers until a fix ships.

## What to expect

- **Acknowledgement within 48 hours.**
- An initial assessment and a proposed timeline shortly after.
- Credit in the release notes when the fix is published, unless you prefer to
  remain anonymous.

## Scope

This tool **inspects the MCP protocol; it does not sandbox the process.** Reports
that amount to "a malicious server can ignore MCP and do its own thing" are a
known and documented limitation, not a vulnerability — pair the proxy with a
container for real isolation.

Genuinely in scope: a way to bypass a configured `block` rule, to make a secret
reach the model unmasked, to forge or silently rewrite the audit chain, or to
make the injection scorer miss a class of published attacks.
