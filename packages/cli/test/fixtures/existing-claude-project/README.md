Fixture for packages/cli/test/initProject.test.ts: an existing project that already uses
Claude Code (CLAUDE.md, .claude/settings.json with permissions and hooks) and GitHub Actions
(.github/workflows/ci.yml). The test copies it into a temporary git repository, commits it,
runs `orvian init --yes` twice and checks the git diff. Nothing here is installed or run.
