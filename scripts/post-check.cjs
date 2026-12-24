const fs = require('node:fs');

const MAX_SUMMARY_CHARS = 65535;
const TRUNCATION_NOTE =
  '\n\n_Report truncated to fit the GitHub Check Run summary limit. See the workflow run summary and uploaded JSON artifact for the full report._';

async function main() {
  const token = process.env.APP_TOKEN;
  const repo = process.env.GITHUB_REPOSITORY;
  const apiUrl = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
  const headSha = process.env.HEAD_SHA;
  const detailsUrl = process.env.DETAILS_URL;
  const outcome = process.env.SCAN_OUTCOME;
  const mdPath = process.env.MARKDOWN_REPORT;
  const vulnCount = process.env.VULNERABILITY_COUNT || '0';
  const newCount = process.env.NEW_ADVISORY_COUNT || '0';
  const scanStatus = process.env.SCAN_STATUS || '';
  const baseCompared = process.env.BASE_COMPARED === 'true';

  if (
    !token ||
    !/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(repo || '') ||
    repo.split('/').some((p) => p === '.' || p === '..') ||
    !/^[0-9a-f]{40}$/.test(headSha || '') ||
    apiUrl !== 'https://api.github.com'
  ) {
    throw new Error('Missing or invalid environment variables for posting GitHub Check Run.');
  }

  const conclusion = outcome === 'success' && scanStatus === 'complete' ? 'success' : 'failure';
  const advisoryWord = vulnCount === '1' ? 'advisory' : 'advisories';

  let title;
  if (conclusion === 'success') {
    title = baseCompared
      ? `Lockfile review passed (${newCount} new, ${vulnCount} total OSV ${advisoryWord})`
      : `Lockfile review passed (${vulnCount} OSV ${advisoryWord})`;
  } else if (!scanStatus) {
    title = 'Lockfile review failed';
  } else if (scanStatus === 'partial') {
    title = 'Lockfile review failed (incomplete scan)';
  } else {
    title = baseCompared
      ? `Lockfile review failed (${newCount} new, ${vulnCount} total OSV ${advisoryWord})`
      : `Lockfile review failed (${vulnCount} OSV ${advisoryWord})`;
  }

  let summary = '';
  if (mdPath && fs.existsSync(mdPath)) {
    summary = fs.readFileSync(mdPath, 'utf8').trim();
  }
  if (!summary) {
    summary =
      conclusion === 'success'
        ? 'Orvian lockfile scan completed without producing a Markdown report.'
        : 'Orvian lockfile scan failed before producing a Markdown report. See the workflow run logs for details.';
  }
  if (summary.length > MAX_SUMMARY_CHARS) {
    let keep = MAX_SUMMARY_CHARS - TRUNCATION_NOTE.length;
    if (keep > 0 && summary.charCodeAt(keep - 1) >= 0xd800 && summary.charCodeAt(keep - 1) <= 0xdbff) {
      keep -= 1;
    }
    summary = `${summary.slice(0, keep)}${TRUNCATION_NOTE}`;
  }

  const response = await fetch(`${apiUrl}/repos/${repo}/check-runs`, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'orvian-dependency-check',
    },
    body: JSON.stringify({
      name: 'Orvian Lockfile Review',
      head_sha: headSha,
      details_url: detailsUrl || undefined,
      status: 'completed',
      conclusion,
      output: {
        title,
        summary,
      },
    }),
  });

  if (!response.ok) {
    throw new Error(
      `GitHub Checks API returned HTTP ${response.status}. Check App installation, token expiry and Checks write permission.`,
    );
  }

  console.log('Posted Orvian Check Run.');
}

main().catch((err) => {
  console.error(
    err instanceof Error && /^(GitHub Checks API returned|Missing or invalid environment)/.test(err.message)
      ? err.message
      : 'Check Run failed. Verify report access and GitHub connectivity.',
  );
  process.exitCode = 1;
});
