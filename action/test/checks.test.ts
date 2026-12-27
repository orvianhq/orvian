import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { it, expect } from 'vitest';
function check(extra: Record<string, string> = {}) {
  return spawnSync(
    process.execPath,
    [
      '-e',
      `
 globalThis.fetch=async (url,options)=>{
   if(url!=='https://api.github.com/repos/team/example/check-runs'||options.redirect!=='error'||options.headers.Authorization!=='Bearer fixture-secret') throw new Error('Unexpected request');
   console.log(options.body);
   return new Response('sensitive-body',{status:Number(process.env.STATUS||201)});
 };
 require('./scripts/post-check.cjs');`,
    ],
    {
      encoding: 'utf8',
      env: {
        APP_TOKEN: 'fixture-secret',
        HEAD_SHA: '1'.repeat(40),
        GITHUB_REPOSITORY: 'team/example',
        SCAN_OUTCOME: 'success',
        SCAN_STATUS: 'complete',
        ...extra,
      },
    },
  );
}
it('posts an authenticated Check Run and fails closed on incomplete analysis', () => {
  const ok = check();
  expect(ok.status).toBe(0);
  expect(JSON.parse(ok.stdout.split('\n')[0]!).conclusion).toBe('success');
  const partial = check({ SCAN_STATUS: 'partial' });
  expect(JSON.parse(partial.stdout.split('\n')[0]!)).toMatchObject({
    conclusion: 'failure',
    output: { title: expect.stringContaining('incomplete') },
  });
});
it.each(['401', '403'])('gives safe remediation for HTTP %s', (STATUS) => {
  const result = check({ STATUS });
  expect(result.status).toBe(1);
  expect(result.stderr).toContain('Checks write');
  expect(result.stdout + result.stderr).not.toMatch(/sensitive-body|fixture-secret/);
});
it('rejects custom endpoints and repository traversal before posting', () => {
  for (const result of [
    check({ GITHUB_API_URL: 'https://example.invalid' }),
    check({ GITHUB_REPOSITORY: '../repo' }),
  ]) {
    expect(result.status).toBe(1);
    expect(result.stdout).toBe('');
  }
});
it('isolates the reporting workflow from untrusted contributions', () => {
  const pr = readFileSync('docs/pilot/pr.yml', 'utf8');
  const weekly = readFileSync('docs/pilot/weekly.yml', 'utf8');
  expect(pr).toContain('contents: read');
  expect(pr).not.toMatch(/write|secrets\.|pull_request_target|run:|uses: \.\//);
  expect(pr).toContain('github.event.pull_request.base.sha');
  expect(weekly).not.toMatch(/pull_request|uses: \.\//);
  expect(weekly).toContain('permissions: {}');
  for (const text of [pr, weekly]) {
    expect(text.match(/persist-credentials: false/g)?.length).toBe(
      text.match(/uses: actions\/checkout/g)?.length,
    );
    for (const line of text.split('\n').filter((l) => l.includes('uses: actions/')))
      expect(line).toMatch(/@[0-9a-f]{40}$/);
  }
});
it('pins the pre-release workflow to the actual checked-in bundle and reads only from the base', async () => {
  const { createHash } = await import('node:crypto');
  const workflow = readFileSync('docs/pilot/pr-vendored.yml', 'utf8');
  const digest = createHash('sha256').update(readFileSync('action/dist/index.mjs')).digest('hex');
  const lines = workflow.split('\n').map((line) => line.trim());
  const read = lines.indexOf('git cat-file blob "$INPUT_POLICY_BASE:.github/orvian.mjs" > "$bundle"');
  const verify = lines.indexOf(`echo "${digest}  $bundle" | sha256sum --check`);
  expect(read).toBeGreaterThanOrEqual(0);
  expect(verify, `Expected verification of bundle SHA-256 ${digest} after reading the base`).toBeGreaterThan(read);
  expect(lines.indexOf('node "$bundle"')).toBeGreaterThan(verify);
  expect(workflow).toContain('contents: read');
  expect(workflow).not.toMatch(/pull_request_target|secrets\.|npm install/);
});
