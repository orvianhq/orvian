# Project Setup, AI Coding Agents, and Building from Source

## One-step project setup (`orvian init`)

Run this in your repository root (or any folder containing `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock`):

```bash
npx @orvianlabs/cli init
```

`orvian init` inspects the project (root and nested workspace lockfiles, git repository, `.github/`, and agent instruction files), prints one combined diff of everything it would add, and asks once for confirmation:

- **`.github/workflows/orvian.yml`**: runs the Orvian Action on pull requests touching any `**/package-lock.json`, `**/pnpm-lock.yaml`, or `**/yarn.lock`, pinned to the full commit SHA of the release (`orvianhq/orvian@<sha> # v0.2.1`), with `fetch-depth: 0`, `persist-credentials: false`, and read-only `permissions: contents: read`. In a single-lockfile repository it sets `lockfile:` to that file; in a multi-lockfile monorepo it omits `lockfile:` so the Action automatically discovers and reviews every changed lockfile in each PR. It fails a pull request that adds a high or critical advisory (`fail-on-new: high`) and keeps the Action's default source and integrity checks. If another workflow already uses `orvianhq/orvian`, none is added. An `orvian.yml` that was edited by hand is left alone; one that only differs in its pin is moved to the new release.
- **Agent instructions**: the same as `orvian init agents` (below), for the agent files that already exist, or for all three if none do.
- **Claude Code `Stop` hook** in `.claude/settings.json`, only when you pass `--hook` (never by default, and not enabled by `--yes`, because it keeps Claude from finishing while the scan fails). When Claude is about to finish and `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` has uncommitted changes, the hook runs `npx --yes @orvianlabs/cli@<this version> scan --fail-on high`. If the scan fails, the hook exits `2`, which makes Claude keep working with the scan output. If Claude is already continuing because of a stop hook, the hook lets it stop so a problem it cannot fix does not loop. Other settings and hooks stay as they were; a settings file Orvian cannot rewrite without changing other lines is left alone, and the hook to add by hand is printed. The hook requires `git` and a POSIX shell (macOS, Linux, WSL).

Flags and subcommands:

- `--dry-run`: shows the changes and writes nothing.
- `--yes`: writes without prompting (required outside a terminal).
- `--hook`: opts into adding the Claude Code `Stop` hook.
- `orvian init github`: sets up only the GitHub Actions workflow.
- `orvian init agents`: sets up only the AI coding agent instructions.

Running `init` again changes nothing that is already set up. It refuses to write through a symbolic link.

## AI coding agents (`orvian init agents`)

`orvian init agents` writes instructions telling an AI coding agent to run `npx @orvianlabs/cli scan --fail-on high` after any dependency change, to fix a failing scan by updating along the advisory's introduction path to a fixed version listed by `npm view <package> versions` (using JSON only through a filter for details), never to pipe the scan through `head` or `tail` (which hides its exit code), and never to bypass the check with `--assume-public-unresolved`, `--allow-unchecked-sources`, a lower threshold, or by disabling it.

```bash
npx @orvianlabs/cli init agents
```

| Agent | File |
| --- | --- |
| Claude Code | `CLAUDE.md` |
| Codex | `AGENTS.md` |
| Antigravity | `.agents/rules/orvian.md` (with `trigger: always_on` frontmatter) |

Orvian only edits the text between its `<!-- orvian:agent-instructions:start -->` and `<!-- orvian:agent-instructions:end -->` markers and leaves the rest of each file untouched. It shows what it will change and asks first; `--yes` skips the prompt (needed outside a terminal), and `--agent claude,codex` picks specific files. Running it again changes nothing unless the instructions changed. It refuses to write through a symbolic link, into a file with damaged markers, or into an existing `.agents/rules/orvian.md` it did not write. Antigravity also reads `AGENTS.md`, so `--agent antigravity` alone is enough if you only use Antigravity.

An MCP server is Planned (not yet available).

## Building from source

`@orvianlabs/cli` is the only official package, published with npm provenance from `github.com/orvianhq/orvian`. To build and run from source instead (requires Node.js 22+):

```bash
git clone https://github.com/orvianhq/orvian.git
cd orvian
npm ci --ignore-scripts
npm run build
node packages/cli/dist/orvian.mjs --help
```

For contributor workflow and testing instructions, see [`CONTRIBUTING.md`](../CONTRIBUTING.md).
