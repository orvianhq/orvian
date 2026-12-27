// Bundle with esbuild for access to the same TypeScript core as the CLI.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { parsePackageLock } from '../../packages/core/src/lockfileParser';
import { isOsvCheckable } from '../../packages/core/src/coverage';
import { isValidNpmPackageName } from '../../packages/core/src/security';
import { queryOsvVulnerabilities } from '../../packages/core/src/osvClient';
import { RequestCache } from '../../packages/core/src/cache';
import { parseSemver, compareSemver } from '../../packages/core/src/semver';
import pins from './corpus.json';
import snapshot from './snapshot.json';

const [, , binary, corpus] = process.argv;
const scanner = resolve(binary);
assert.equal(createHash('sha256').update(readFileSync(scanner)).digest('hex'),
  'f9f25499a2c8cc367b3af45df2ea7eeca7fbccceab9c35079968f4b3652194be');
const work = mkdtempSync(join(tmpdir(), 'orvian-diff-'));
const db = join(work, 'osv-scalibr', 'npm');
const file = join(work, 'package-lock.json');

// Only the committed subset's single-interval SEMVER ranges are supported.
// Simulate the OSV query endpoint independently of the scanner's output.
function matches(query, advisory) {
  return advisory.affected.some(({ package: pkg, ranges }) => {
    if (pkg.name !== query.package.name || pkg.ecosystem !== query.package.ecosystem) return false;
    const version = parseSemver(query.version);
    assert(version);
    return ranges.some(({ type, events }) => {
      assert.equal(type, 'SEMVER');
      assert.equal(events.length, 2);
      const [{ introduced }, { fixed, last_affected }] = events;
      return compareSemver(version, parseSemver(introduced)) >= 0 &&
        (fixed ? compareSemver(version, parseSemver(fixed)) < 0
          : compareSemver(version, parseSemver(last_affected)) <= 0);
    });
  });
}
async function replay(url, options) {
  if (String(url) === 'https://api.osv.dev/v1/querybatch') {
    const { queries } = JSON.parse(options.body);
    return Response.json({ results: queries.map(q => ({
      vulns: snapshot.filter(v => matches(q, v)).map(({ id }) => ({ id })),
    })) });
  }
  const detail = snapshot.find(v => String(url) === 'https://api.osv.dev/v1/vulns/' + v.id);
  assert(detail);
  return Response.json(detail);
}

function identity(name, version) {
  assert(isValidNpmPackageName(name) && (version === '' || parseSemver(version)), 'unexpected package identity');
  return name + '@' + version;
}
const difference = (a, b) => [...a].filter(x => !b.has(x)).sort();
async function compare(index) {
  const [repo, sha] = pins[index];
  const raw = readFileSync(join(corpus, repo, sha, 'package-lock.json'), 'utf8');
  const parsed = parsePackageLock(raw, 'package-lock.json');
  const entries = JSON.parse(raw).packages;
  const paths = new Set();
  const ours = new Set(), eligible = new Set();
  for (const dep of parsed.dependencies) {
    assert.equal(dep.dev, dep.paths.every(path => entries[path].dev === true));
    for (const path of dep.paths) paths.add(path);
    if (dep.sourceType === 'local') continue;
    const key = identity(dep.name, dep.resolvedVersion);
    ours.add(key);
    if (isOsvCheckable(dep)) eligible.add(key);
  }
  assert.deepEqual([...paths].sort(), Object.keys(entries).filter(Boolean).sort());
  const result = await queryOsvVulnerabilities(parsed.dependencies, {
    cache: new RequestCache({ persistence: null }), fetchImpl: replay,
  });
  assert.equal(result.status, 'ok');
  const hits = new Set(result.findings.map(v => identity(v.packageName, v.packageVersion) + ' ' + v.id));

  // Isolate the input from repository configuration, manifests and other files.
  writeFileSync(file, raw);
  const run = spawnSync(scanner, ['scan', 'source', '--offline', '--all-packages', '-f', 'json', '-L', file], {
    cwd: work, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024,
    env: { HOME: work, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: work },
  });
  assert([0, 1].includes(run.status) && run.stderr.includes('Loaded npm local db') &&
    !/error|failed/i.test(run.stderr), 'incomplete offline scan');
  const { results } = JSON.parse(run.stdout);
  assert.equal(results.length, 1);
  const theirs = new Set(), otherHits = new Set();
  for (const item of results[0].packages) {
    const pkg = item.package;
    assert.equal(pkg.ecosystem, 'npm');
    const key = identity(pkg.name, pkg.version);
    theirs.add(key);
    for (const v of item.vulnerabilities ?? []) {
      assert(snapshot.some(record => record.id === v.id));
      otherHits.add(key + ' ' + v.id);
    }
  }
  assert.equal(run.status, Number(otherHits.size > 0));
  return {
    index, paths: paths.size, inventory: ours.size, eligible: eligible.size, scanner: theirs.size,
    inventoryOnly: difference(ours, theirs), scannerOnly: difference(theirs, ours),
    shared: [...hits].filter(x => otherHits.has(x)).sort(),
    orvianOnlyHits: difference(hits, otherHits),
    scannerOnlyHits: difference(otherHits, hits).map(hit => ({
      hit, eligible: eligible.has(hit.split(' ')[0]),
    })),
  };
}

try {
  mkdirSync(db, { recursive: true });
  const names = snapshot.map(v => {
    const name = v.id + '.json';
    writeFileSync(join(work, name), JSON.stringify(v));
    return name;
  });
  execFileSync('zip', ['-q', join(db, 'all.zip'), ...names], { cwd: work });
  const rows = [];
  for (const index of pins.keys()) {
    console.error('Comparing fixture', index);
    rows.push(await compare(index));
  }
  assert(rows.some(row => row.shared.length), 'no positive control');
  console.log(JSON.stringify(rows, null, 2));
} finally {
  rmSync(work, { recursive: true, force: true });
}
