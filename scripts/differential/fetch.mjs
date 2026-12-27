// Optional online preparation for the pinned public corpus. No manifests or installs.
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import pins from './corpus.json' with { type: 'json' };

for (const [repo, sha] of pins) {
  if (!/^[A-Za-z0-9_-]+\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(repo) ||
      repo.includes('..') || !/^[a-f0-9]{40}$/.test(sha)) throw Error('Invalid fixture pin');
  const dir = join(process.argv[2], repo, sha);
  await mkdir(dir, { recursive: true });
  const url = 'https://raw.githubusercontent.com/' + repo + '/' + sha + '/package-lock.json';
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw Error('Fixture fetch failed: ' + res.status);
  let size = 0;
  const chunks = [];
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > 3000000) throw Error('Oversized fixture');
    chunks.push(chunk);
  }
  await writeFile(join(dir, 'package-lock.json'), Buffer.concat(chunks), { flag: 'wx', mode: 0o600 });
}
