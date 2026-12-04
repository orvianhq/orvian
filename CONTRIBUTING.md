# Contributing to Orvian

Thanks for your interest. Bug reports, fixtures for unsupported lockfile shapes and focused pull requests are welcome.

## Setup

Requires Node.js 22 or newer.

```bash
npm ci --ignore-scripts
```

## Before opening a pull request

```bash
npm run typecheck
npm test
npm run build
```

If your change touches `packages/core/src` or `action/src`, commit the rebuilt `action/dist/index.mjs`. CI checks that it matches the source.

## Guidelines

- Read [AGENTS.md](AGENTS.md). It lists the invariants the code relies on.
- Keep `packages/core` platform-independent (no Node-only or DOM-only imports outside the existing storage module).
- Never install, import or execute analyzed packages.
- Treat lockfiles and API responses as untrusted input.
- Do not add origins to the network allowlist without discussion in an issue first.
- Add deterministic Vitest tests for behavior changes. Mock network calls.
- Do not include real secrets, credentials or private lockfiles in fixtures.
- Keep dependencies minimal. New runtime dependencies need a clear reason.

## Security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
