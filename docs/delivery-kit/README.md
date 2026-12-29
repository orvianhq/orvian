# Client delivery kit

For private GitHub repositories using npm lockfile v2/3, pnpm v6/9 or Yarn Classic/Berry. This checkout labels offline review a **source preview**. Verify the approved CLI lists `review` and the Action supports `policy-review` before scheduling. The local CLI manifest and default Action pin say 0.2.2. Compatibility with 0.3.1 is unverified.

## Founder runbook

1. Confirm scope and send [onboarding](onboarding.md), [rollout](presets/agency-rollout.json), the intake helper and reviewed build instructions. Quote $1,250 or $750 for a design partner through five repos, plus $150 each for repos 6–15. Split larger requests before quoting. Keep the alias map with the client.
2. Group the returned rows by format, mirror needs and existing findings. Pick one root file per repo. Have the owner substitute approved hosts locally. Ask for a sanitized rule example only when counts cannot resolve a decision.
3. Have the client run [sample PRs](verification.md) in parallel. Compare local and CI evidence, then repeat under the target policy while the job is optional.
4. Deliver the [handover](handover.md) with a decision per alias. Record pending checks as gaps. The owner controls enforcement.
5. For the $450 quarterly service, request the same alias order and [quarterly evidence](quarterly.md), return the updated report and hold the checkup call.

## Choose a starting policy

Copy the selected JSON as `.orvian.json` at the repository root. All three use the same format-specific defaults and cover all supported managers.

| Preset | Integrity | Blocking behavior | Choose when |
| --- | --- | --- | --- |
| [agency-rollout](presets/agency-rollout.json) | present | None for findings | Inventory existing debt and test PRs |
| [agency-monorepo](presets/agency-monorepo.json) | present | High only | Mixed workspaces need script and same-host path notices without blocking |
| [agency-strict](presets/agency-strict.json) | SHA-512 | High and medium | Every covered file meets the stronger pin requirement and owners reviewed build hints |

High includes source, integrity, mismatch, changed and removed. Medium includes script and path. These are local policy levels. No OSV or npm metadata lookups run here. Even rollout returns 2 for incomplete review.

- Defaults allow registry.npmjs.org and, for Classic only, registry.yarnpkg.com. An explicit `allowedSources` replaces defaults across **all** files. List every approved lowercase host, no schemes or paths. Denial wins. Confirm pnpm/Berry registry overrides locally because a lockfile can imply a public host.
- Classic SHA-1 pins may meet present but fail strict. Check missing npm resolved URLs and Berry checksums before tightening. Inspect script hints with the owner. Do not broadly waive a rule to clear an old fixture.
- Use the [exact exception example](../pilot.md#policy-version-1) only for script or static integrity. Match file, package and version, with a reason of at least ten characters. All matching copies in that file are covered. Track owner, expiry and ticket outside JSON. No automatic expiry. Recheck on upgrades.

## Setup audit

| Friction across five repos | Delivery decision |
| --- | --- |
| `npx @orvianlabs/cli init` can fetch a CLI and write agent files. `init github --dry-run` previews only the standard workflow. It targets a lone lockfile or discovers changed files, filters PR paths and sets `fail-on-new: high`. | Neither command creates offline policy. Inventory existing required jobs and online lookups. Keep separate checks under separate names and review before replacing any. |
| Review reads Git objects. An emailed diff, an edited working tree or a linked worktree cannot reproduce the run. | Client runs in standalone clones. Report a sanitized diff as context only, never verified coverage. |
| Every tracked supported file counts, including fixtures and vendor copies. Pre-existing findings can fail unrelated PRs. | Reconcile file counts first. Check [input limits](../pilot.md#troubleshooting-and-removal), especially 50 files per tree and 48 MiB across both sides. No per-folder policy switch. |
| A PR validates the proposed policy but uses the base rules. Summaries can truncate. | Land policy separately. Rebase samples, verify full local results and record which revision the owner checked. |
