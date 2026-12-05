import { sanitizeText } from '@orvianlabs/core/security';
import { runCli } from './orvian';

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(
      `Error: ${sanitizeText(err instanceof Error ? err.message : String(err))}\n`,
    );
    process.exitCode = 2;
  });
