# Private GitHub evaluation

Use this guide with a reviewed build containing `policy-review`. The remote Action templates require the full 40-character release commit in place of `REVIEWED_RELEASE_SHA`. Versions before 0.3.0 and `orvian init` use the standard scanner and cannot enforce this policy. Never run a workflow with an unknown input against an earlier pin.

## Install and verify

Target 10–15 minutes (unmeasured) once repository access and the reviewed pin are available. Actual time depends on branch approvals, runner queues and repository size.

1. Pick a private test repository with a tracked npm v2/3, pnpm v6/9 or Yarn Classic/Berry lockfile. Enable Actions and allow the pinned checkout and Orvian actions. Use a clean GitHub-hosted runner. No App, PAT or additional secrets are needed for PRs.
2. Copy [recommended.json](pilot/recommended.json) to `.orvian.json` at the root. Add trusted registry mirrors if necessary. Commit it to the protected base **before** enabling the workflow. Require owner review on the policy, workflow files and exceptions. Consider an initial `blockAt: "none"` inventory to discuss existing issues.
3. Copy [pr.yml](pilot/pr.yml) to `.github/workflows/orvian.yml`, replace the release placeholder and review the diff. Merge through normal change control. Do not use pull_request_target, execute repository code, restore caches, install packages, attach secrets or point uses at a PR checkout. Protect workflow changes separately. A contributor can propose a workflow that bypasses the check.
4. Open an isolated test PR with an ordinary change. Confirm the review job reports all expected lockfiles, the committed revision and skipped lookups. Inspect the summary even if the check passes. On a disposable fixture change an HTTPS registry host to mirror.example.invalid without changing the package version. Expect an orvian/source annotation, a failing job under the recommended policy and a remediation. Restore the original file and rerun. Do not install the altered dependency. Compare the inventory with tracked files before requiring this job in branch protection.
5. For a local rehearsal build the trusted Orvian checkout separately using Node 22+ and Git. Run `npm ci --ignore-scripts`, `npm run typecheck`, `npm test` and `npm run build` there only. Set `ORVIAN` to the absolute path of that checkout's `packages/cli/dist/orvian.mjs`. In a standalone customer clone run `node "$ORVIAN" review markdown .` and `node "$ORVIAN" review markdown --base FULL_BASE_SHA .` with a real base commit. Only committed HEAD is reviewed. Do not build inside the customer repository.

## Running before a public release

An authorized evaluator can instead use [pr-vendored.yml](pilot/pr-vendored.yml) at step 3. No remote Orvian pin or npm installation is needed on the runner. Obtain the reviewed build directly from the founder. After review, copy the exact bytes of `action/dist/index.mjs` to `.github/orvian.mjs` and the Apache license to `.github/orvian-LICENSE` alongside the policy **on the protected base first**. Preserve LF endings and the license. Check that `sha256sum .github/orvian.mjs` matches the literal in the workflow. Verify the digest independently with the founder. Never regenerate that literal from a PR. Only then enable the workflow. Use one PR workflow at a time.

This template reads just the pinned scanner from the base with Git, checks its digest and executes the verified copy in runner temporary storage under Node 24. It never invokes the PR copy. Use ordinary GitHub-hosted Ubuntu runners. A digest failure means stop and verify the build, line endings and approved revision. For upgrades coordinate the protected bundle and workflow checksum change under owner review. Remove both vendored files on uninstall. For weekly evaluations before publication use the CLI procedure below.

## What runs

Checkout reads Git contents and history using the ephemeral contents-read token. It does not persist credentials. The Action reads Git trees, the root policy and supported lockfile blobs by object ID. It evaluates **every tracked lockfile**, including fixtures and vendored copies. It ignores untracked files and submodule contents. Workspace links normally have no registry or integrity requirements. Review replacing an external entry at the same path with a link, and external or parent-relative npm link targets. The PR uses the base policy, validates the proposed one and compares the checkout (normally the merge commit) with the event base. Policy changes take effect after merging. Use separate PRs for exceptions. Scheduled reviews use each HEAD policy.

The runner fetches GitHub Actions and repository data from GitHub. Analysis in these templates makes no upstream calls. GitHub receives logs, annotations, summaries and explicitly uploaded artifacts. No Orvian-operated service receives files or findings. Repo readers may see package identities, lockfile paths, host evidence and commit IDs. Use only authorized readers. Keep secrets out of all repository metadata. The built-in job check needs no write permission. Separate Checks API publishing would need Checks write and is unnecessary here.

Policy mode replaces the standard scan. Do not combine it with standard gating, target, report-path or advisory flags. It requires local-only. It emits json-report, markdown-report, sarif-report and scan-status. Files live under a fresh runner temporary directory. The first ten findings per repository are annotated. Cross-repository annotations include the relative path in text to avoid attaching a result to an unrelated file in the reporting repository. Large summaries are truncated with a notice. For full output use the report files. Exit 0 means no blocking local finding, 1 a policy failure, 2 invalid input or missing coverage. A missing repository or failing scan takes precedence over a violation. The normal scanner and its separate online thresholds are described in [checks and options](checks-and-options.md).

## Policy version 1

JSON object up to 64 KiB. Required keys are version (number 1), minimumIntegrity and blockAt. Unknown and duplicate keys fail. Start from [recommended](pilot/recommended.json) or [strict](pilot/strict.json). Apply the same reviewed file in each repository.

| Field | Accepted values and effect |
| --- | --- |
| allowedSources | Optional nonempty list of lowercase canonical HTTPS registry hosts, optionally with nondefault port. Default registry.npmjs.org plus registry.yarnpkg.com for Classic only. No wildcards, schemes or paths. |
| deniedSources | Optional nonempty host list. Denial wins. Missing, HTTP, Git and file downloads fail source policy. pnpm and Berry can imply a public registry. Check actual package manager overrides separately. |
| minimumIntegrity | present requires a recognizable SHA-1, SHA-256, SHA-384 or SHA-512 SRI pin. sha512 requires SHA-512. This checks shape, never the downloaded bytes. |
| blockAt | high blocks source, integrity, mismatch, changed and removed. medium also blocks script and path. none retains findings as advisory. This threshold is independent of OSV severity. |
| exceptions | Optional array of up to 100 exact records. Only script or integrity (static pin requirement) may be excepted. Supply a package name, exact version, relative lockfile and a reason of at least ten characters. Applies to all copies of that package version in that file. Owner review is required operationally. Reasons remain in Git. |

Example with a scoped exception

```json
{
  "version": 1,
  "allowedSources": ["registry.npmjs.org", "packages.example.org"],
  "deniedSources": ["retired.example.org"],
  "minimumIntegrity": "sha512",
  "blockAt": "medium",
  "exceptions": [
    {"rule":"script","package":"native-addon","version":"1.2.3","file":"app/package-lock.json","reason":"Build team reviewed the native compilation step in SEC-42"}
  ]
}
```

Rule IDs use the orvian/ prefix. Source and integrity inspect entries. Mismatch covers parser signals including conflicting package identities. Script uses lockfile flags where available, including pnpm build hints. It cannot establish which code runs. PR comparisons add changed for same-version integrity changes or unverified upgrades, path for same-host URL changes and removed for deleted lockfiles. Deleting the last lockfile fails coverage. Moving a lockfile requires migration review. Advisory and excepted signals stay visible. A violation confirms a policy condition, never a compromise.

## Weekly customer-owned reporting

From a trusted parent directory with standalone clones named api and web, run the following with the trusted CLI path above. Keep reports in a fresh, restricted directory outside the clones. Both commands return the enforcement exit code even when they produce reports.

```sh
umask 077
node "$ORVIAN" review json api web > weekly.json
node "$ORVIAN" review markdown api web > weekly.md
```

Use `review sarif` for local SARIF. Pass `api@FULL_PREVIOUS_SHA` instead of api to compare with a previous successful revision from the JSON report. Both inventories use today's policy. Starting with v0.3.1, missing or unreadable requested history sets `historyUnavailable`, marks the report partial and returns 2. The complete count covers current inventories only. On v0.3.0 check history explicitly before advancing baselines, even on exit 0. Compare only local findings, keyed by file, rule, package, version, evidence and disposition. Resolved means no longer observed in a retained file. Removed files are listed separately. Confirm coverage before closing tickets. Weekly inventories cannot recreate every PR change. Keep the PR check enabled.

By default OSV is skipped. Only with customer approval on trusted revisions, run `node "$ORVIAN" review json --osv --exclude-scope @internal,@company api web`. This sends eligible names and versions to api.osv.dev and requests matched advisory IDs there. No npm metadata is requested. Check registry assumptions and exclusions first. Use Markdown or JSON. Per-repository OSV counts and matches are separate from local gates. Excluded, uncheckable or unavailable results mean partial coverage and exit 2. A match does not establish exploitability. For advisory enforcement use standard scan --fail-on separately. Never run the online option on unreviewed PRs.

For automation use [weekly.yml](pilot/weekly.yml) in a dedicated **private** reporting repository limited to people authorized for all inputs. Protect main and restrict the lockfile-reporting environment to that branch. Create a fine-grained expiring REPORT_READ_TOKEN environment secret with Contents read for only the named repositories plus GitHub's required metadata access. Obtain organization approval where required. No organization discovery or write permission. Substitute the reviewed SHA, repository names, default branch and directory aliases. Keep checkout IDs, paths, ORVIAN_FAILED_CHECKOUTS, final failure condition and policy-review list in sync. Failed checkouts are excluded even when a directory remains. Only checkout steps receive the secret. Start with workflow_dispatch and inspect the summary and 14-day JSON/Markdown artifact before relying on Monday's 13:17 UTC schedule. Retention is subject to customer settings. For history, set the optional API_PREVIOUS and WEB_PREVIOUS Actions variables to full commit IDs from the last successful report. Leave unset on the first run. No report artifacts are read as code or fed back automatically.

## Troubleshooting and removal

- Checkout denied or 401/403/404 means check Actions allowlists, repository selection, token expiry, organization approval and read permission. Rerun with a renewed credential. Never print it. PRs use a fresh automatic token on rerun.
- Missing base means check fetch-depth 0, event SHA and base policy. Do not disable comparison. Missing checkout is not-scanned. Partial clones, malformed input, unsupported formats and unreadable checkouts can fail. A checkout step failure invalidates that repository's results even if files remain.
- Limits per review include 25 directories, 50 lockfiles per tree, 8 MiB tree listing, 15 MiB per file, 48 MiB combined lockfile input per inventory and 5,000 local findings per repository. Use ordinary standalone Git clones. Supported directory segments start with an ASCII letter, digit, underscore or hyphen and may also contain dots. Paths are limited to 220 characters. Symlink lockfiles are refused. Keep supported lockfiles outside hidden folders or rename those folders. Review unsupported cases manually.
- If workflows time out or produce no report, record a failed review, investigate runner logs and repeat. Never infer a clean scan. If the optional App fails, check installation and Checks write permission. Use the native job while investigating.
- Remove required status rules first. Delete workflows, policy and any optional App installation, revoke the reporting token, remove secrets and delete runs, artifacts and local reports under customer retention rules. Clear browser site data if used. Git history and backups follow customer policy.

## Verifying scheduled delivery

A manual dispatch or a local rehearsal only exercises the reporting code. To verify the schedule in an authorized synthetic reporting repository, record the following evidence before enabling unattended use.

1. Confirm the workflow is enabled on the default branch, the branch matches the job and environment restrictions, and checkout aliases match the explicit list. Record the intended Monday 13:17 UTC occurrence, workflow commit and reviewed Action SHA.
2. Capture the run ID, event type `schedule`, branch, actual start time and conclusion. A dispatch is a separate run. If no scheduled run appears by the team's review deadline, record a missed report and use an authorized manual review. Do not advance previous revisions on a missed run.
3. Reconcile expected aliases, checkout outcomes, exact target commits and supported tracked files with the report. Require complete current inventories and every requested history. Confirm an offline review says OSV skipped. Reconcile per-repository high and medium counts including excepted findings with the aggregate. Check dispositions separately.
4. Check the artifact ID, expiry, restricted readership and JSON/Markdown agreement, including failed runs that produced a report. Missing coverage must remain visible even when another repository violates policy. Keep evidence in the restricted reporting repository. Record only redacted operational results elsewhere.
