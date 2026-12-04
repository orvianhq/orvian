// Entry point for action/dist/index.mjs. Kept separate from index.ts so the Action runs
// whatever path it is started through (including a symlink); there is no "is main module"
// check that can silently skip the scan.
import { runGitHubAction } from './index';

runGitHubAction()
  .then((code) => {
    process.exitCode = code;
  })
  .catch(() => {
    process.exitCode = 2;
  });
