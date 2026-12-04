import { fetchJsonWithRetry, fetchTextWithRetry, HttpError, UpstreamPolicyError } from './http';
import { MAX_LOCKFILE_BYTES } from './lockfileParser';
import { parseGitHubRepoInput } from './security';

const GITHUB_API_ORIGINS = new Set(['https://api.github.com']);
const GITHUB_RAW_ORIGINS = new Set(['https://raw.githubusercontent.com']);

interface GitHubRepoInfo {
  default_branch?: unknown;
  full_name?: unknown;
}

export interface GitHubImportResult {
  rawText: string;
  fileName: string;
  sourceLabel: string;
  owner: string;
  repo: string;
  ref: string;
}

export interface FetchGitHubLockfileOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

/**
 * Fetches a package-lock.json from a public GitHub repository using strictly fixed,
 * validated GitHub endpoints. Never fetches arbitrary URLs or sends credentials.
 */
export async function fetchPublicGitHubLockfile(
  repoInput: string,
  lockfilePath = 'package-lock.json',
  options: FetchGitHubLockfileOptions = {},
): Promise<GitHubImportResult> {
  const target = parseGitHubRepoInput(repoInput, lockfilePath);
  const { signal, fetchImpl } = options;

  let resolvedRef = target.ref;

  // Ask the API for the canonical name (renamed repositories redirect to /repositories/<id>,
  // which is followed only within https://api.github.com) and, if needed, the default branch.
  {
    try {
      const apiUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`;
      const repoInfo = await fetchJsonWithRetry<GitHubRepoInfo>(apiUrl, {
        method: 'GET',
        timeoutMs: 10_000,
        retries: 1,
        signal,
        fetchImpl,
        allowedOrigins: GITHUB_API_ORIGINS,
        redirects: 'same-origin',
      });

      if (typeof repoInfo?.full_name === 'string') {
        // Validated like user input before it is used in a URL.
        const canonical = parseGitHubRepoInput(repoInfo.full_name, target.lockfilePath);
        target.owner = canonical.owner;
        target.repo = canonical.repo;
      }
      if (!resolvedRef) {
        resolvedRef =
          typeof repoInfo?.default_branch === 'string' && repoInfo.default_branch.trim()
            ? repoInfo.default_branch.trim()
            : 'main';
      }
    } catch (err) {
      if (err instanceof HttpError && err.status === 404) {
        throw new Error(
          `Public GitHub repository "${target.owner}/${target.repo}" was not found (private repositories require local upload or the CLI).`,
        );
      }
      if (err instanceof HttpError && err.status === 403) {
        // Unauthenticated GitHub API rate limit: try common default branch directly on raw.githubusercontent.com
        resolvedRef ??= 'main';
      } else {
        throw err;
      }
    }
  }

  const encodedPath = target.lockfilePath
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const encodedRef = resolvedRef
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');

  const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/${encodedRef}/${encodedPath}`;

  let rawText: string;
  try {
    rawText = await fetchTextWithRetry(rawUrl, {
      method: 'GET',
      timeoutMs: 30_000,
      retries: 1,
      signal,
      fetchImpl,
      allowedOrigins: GITHUB_RAW_ORIGINS,
      maxBytes: MAX_LOCKFILE_BYTES,
    });
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) {
      throw new Error(
        `Could not find "${target.lockfilePath}" on branch "${resolvedRef}" in ${target.owner}/${target.repo}.`,
      );
    }
    if (err instanceof UpstreamPolicyError && /too large/i.test(err.message)) {
      throw new Error('Remote lockfile exceeds the 15 MB size limit.');
    }
    throw err;
  }

  return {
    rawText,
    fileName: target.lockfilePath.split('/').pop() || 'package-lock.json',
    sourceLabel: `GitHub: ${target.owner}/${target.repo}@${resolvedRef}`,
    owner: target.owner,
    repo: target.repo,
    ref: resolvedRef,
  };
}
