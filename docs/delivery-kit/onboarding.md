# Private CI onboarding · client checklist

**You keep repository access.** Assign one Actions administrator and one policy approver. Return only the reviewed intake below. Keep the repo-to-alias key private.

- [ ] Choose 1–15 repositories. Keep a stable order R01 through R15. For each, note package manager and lockfile generation, expected tracked file count including fixtures, mirror use, required jobs, automerge and desired blocking rules. Identify two disposable PR cases.
- [ ] Confirm Node 22+, Git, Actions and the [reviewed build prerequisites](verification.md). Use full standalone clones with simple directory names under one trusted parent. Keep the supplied CLI and intake script outside the clones. Independently verify both before execution.
- [ ] For new setups, copy [agency-rollout.json](presets/agency-rollout.json) to root `.orvian.json` on a client-controlled trial branch and record it in Git. For existing setups keep the approved policy. Check out the intended committed revision in each clone. Review ignores unstaged and staged edits.
- [ ] From the parent directory, replace paths and folder names below in order. The helper runs offline review once per folder. For a single repo supply just one folder.

```sh
ORVIAN=/absolute/path/orvian.mjs node /absolute/path/intake.mjs api web admin mobile jobs
```

- [ ] Confirm each row's file count locally. Exit 0 means no blocking condition, 1 means violation, 2 means incomplete. Inspect errors privately with `node /absolute/path/orvian.mjs review markdown api` from the parent. Mark missing or unsupported files as gaps.
- [ ] Return only reviewed count rows and one line per alias using the form below. If local execution is unavailable, send sanitized policy settings and minimal before/after lockfile fields with placeholders. Mark the result **unverified** until you run it.

```text
R__ | manager/format __ | expected files __ | mirror yes/no __
current preset or settings __ | required jobs/automerge __ | desired gate __
sample IDs __ | exception IDs and review dates __ | owner role __ | gaps __
```

- [ ] Remove private names, paths, hosts, URLs, credentials, hashes, commit IDs, ticket links and personal data. Never send source, whole lockfiles, raw output, registry config, logs, tokens or invitations. Agree on a deletion date for sanitized notes.
- [ ] Follow [verification](verification.md). Return only sample aliases, expected and observed rules, exit codes, coverage and gate state. Retain detailed evidence internally.
