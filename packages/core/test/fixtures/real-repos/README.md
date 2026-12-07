# Real-repository lockfile fixtures

Unmodified `package-lock.json` files from six public repositories, pinned by commit and checked by SHA-256 (`manifest.json`). They were downloaded from `raw.githubusercontent.com` on 2026-12-07. Tests read them as data only. Nothing from them is installed or executed, and no test that uses them reaches the network.

The files are named `<owner>__<repo>.package-lock.json`, not `package-lock.json`, so dependency scanners and Dependabot do not treat them as this repository's dependencies.

| Repository | Commit | Third-party packages | Not checked before | Not checked now | Checked with `--assume-public-unresolved` |
| --- | --- | --- | --- | --- | --- |
| npm/cli | `8322186` | 993 | 653 | 653 | 993 (653 assumed public) |
| microsoft/vscode-test | `f4ed7c4` | 265 | 159 | 159 | 265 (159 assumed public) |
| docker/docs | `183a94a` | 257 | 6 | 0 | 257 |
| microsoft/vscode-vsce | `92a7e53` | 273 | 0 | 0 | 273 |
| axios/axios | `1ac7a18` | 679 | 0 | 0 | 679 |
| expressjs/expressjs.com | `32c51f6` | 924 | 0 | 0 | 924 |

## Why each unchecked package is unchecked

**npm/cli (653):**

- 170 are bundled by the project itself. The root package `npm` lists them in `bundleDependencies`, and npm records no `resolved` URL for bundled entries. The bundler is the project, not a package from the public registry, so their origin is not proven. Reason: `bundled, origin not proven`.
- 483 have no `resolved` URL and no `integrity`, and are not bundled. The repository's `.npmrc` does not set `omit-lockfile-registry-resolved`, so the lockfile does not say where they came from. A likely cause is that npm built these entries from a `node_modules` tree that was already on disk (npm/cli commits part of its `node_modules`), but the lockfile alone cannot prove it. Reason: `no resolved URL, registry not recorded`.

**microsoft/vscode-test (159):** all 159 have no `resolved` URL and no `integrity`, and none is bundled. The repository has no `.npmrc`. The cause cannot be determined from the repository. Reason: `no resolved URL, registry not recorded`.

**docker/docs (6, now checked):** `@emnapi/core`, `@emnapi/runtime`, `@emnapi/wasi-threads`, `@napi-rs/wasm-runtime`, `@tybys/wasm-util` and `tslib` are bundled inside `@tailwindcss/oxide-wasm32-wasi`, which resolves from `registry.npmjs.org`. Their names and versions are part of a public tarball, so they are now checked against OSV.

No fixture has an npm alias without a resolved URL, a git or file dependency, or a private registry. Those categories are covered by synthetic lockfiles in `coverageCategories.test.ts`.

## Updating a fixture

Download the lockfile at a new commit from `https://raw.githubusercontent.com/<owner>/<repo>/<commit>/package-lock.json`, replace the file, update `commit`, `source`, `sha256` and `bytes` in `manifest.json`, and update the expected counts in `realRepoFixtures.test.ts` and in the table above.
