// Run from the parent of the client's standalone clones. Never relay raw CLI output.
import { spawnSync } from 'node:child_process';
import { isAbsolute } from 'node:path';

const dirs = process.argv.slice(2);
const cli = process.env.ORVIAN;
const rules = ['source', 'integrity', 'script', 'mismatch', 'changed', 'path', 'removed'];
const dispositions = ['advisory', 'violation', 'excepted'];

try {
  if (!cli || !isAbsolute(cli) || dirs.length < 1 || dirs.length > 15 ||
      new Set(dirs).size !== dirs.length || dirs.some(d => !/^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/.test(d))) {
    throw new Error();
  }
  console.log('Alias | Files | Exit | Rule counts (advisory/violation/excepted)');
  let exit = 0;
  for (const [index, dir] of dirs.entries()) {
    const alias = 'R' + String(index + 1).padStart(2, '0');
    const result = spawnSync(process.execPath, [cli, 'review', 'json', dir], {
      encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 120000,
    });
    try {
      const report = JSON.parse(result.stdout);
      const [repo] = report.repositories;
      if (result.error || ![0, 1].includes(result.status) || report.code !== result.status ||
          report.version !== 1 || report.mode !== 'inventory' || report.advisories !== 'skipped' ||
          report.repositories.length !== 1 || repo.name !== dir || repo.status !== 'complete' ||
          !Array.isArray(repo.files) || !repo.files.length || !Array.isArray(repo.findings)) throw new Error();
      const counts = rules.map(() => [0, 0, 0]);
      for (const f of repo.findings) {
        const row = rules.findIndex(rule => f.rule === 'orvian/' + rule);
        const col = dispositions.indexOf(f.disposition);
        if (row < 0 || col < 0) throw new Error();
        counts[row][col]++;
      }
      const summary = counts.flatMap((row, i) => row.some(Boolean) ? [rules[i] + ' ' + row.join('/')] : []);
      console.log([alias, repo.files.length, result.status, summary.join(', ') || 'none observed'].join(' | '));
      exit = Math.max(exit, result.status);
    } catch {
      console.log(alias + ' | unknown | 2 | incomplete, inspect locally');
      exit = 2;
    }
  }
  process.exitCode = exit;
} catch {
  console.error('Set ORVIAN to an absolute CLI bundle path and supply 1–15 distinct simple directory names.');
  process.exitCode = 2;
}
