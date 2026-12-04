# Security Policy

This policy covers the Orvian analysis core (`packages/core`), the CLI (`packages/cli`) and the GitHub Action (`action/`, `action.yml`). Reports about the website at https://orvianlabs.dev are also welcome through the same channels.

## Supported versions

Orvian is in early development and has no tagged releases yet. Security fixes are made on the `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately by either:

- GitHub private vulnerability reporting: **Security** tab → **Report a vulnerability** in https://github.com/orvianhq/orvian, or
- Email: hello@orvianlabs.dev

Please include:

- The affected component (core, CLI, Action or website)
- The commit SHA you tested
- Steps to reproduce, ideally with a minimal sanitized lockfile
- The impact you expect (for example: origin allowlist bypass, path traversal, command injection, output injection, denial of service)

## What to expect

Orvian is maintained by a small team. We aim to acknowledge reports within 72 hours, keep you informed while we work on a fix, add a regression test, and credit you in the changelog if you wish once a fix is available.

## Security design

- Lockfiles and upstream API responses are treated as untrusted input.
- Analyzed packages are never installed, imported or executed.
- Outbound requests are limited to an HTTPS origin allowlist in `packages/core/src/http.ts`.
- Package names, versions and GitHub identifiers are validated before URLs are built (`packages/core/src/security.ts`).
- Packages from non-public registries are excluded from external lookups, and URL credentials are stripped.
- The Action runs `git` through `execFileSync` with argument arrays (no shell) and validates paths and refs before use.
