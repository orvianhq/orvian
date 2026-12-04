import { fetchJsonWithRetry, fetchWithRetry, HttpError } from './http';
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

  if (!resolvedRef) {
    try {
      const apiUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`;
      const repoInfo = await fetchJsonWithRetry<GitHubRepoInfo>(apiUrl, {
        method: 'GET',
        timeoutMs: 10_000,
        retries: 1,
        signal,
        fetchImpl,
        allowedOrigins: GITHUB_API_ORIGINS,
      });

      if (typeof repoInfo?.default_branch === 'string' && repoInfo.default_branch.trim()) {
        resolvedRef = repoInfo.default_branch.trim();
      } else {
        resolvedRef = 'main';
      }
    } catch (err) {
      if (err instanceof HttpError && err.status === 404) {
        throw new Error(
          `Public GitHub repository "${target.owner}/${target.repo}" was not found (private repositories require local upload or the CLI).`,
        );
      }
      if (err instanceof HttpError && err.status === 403) {
        // Unauthenticated GitHub API rate limit: try common default branch directly on raw.githubusercontent.com
        resolvedRef = 'main';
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

  let response: Response;
  try {
    response = await fetchWithRetry(rawUrl, {
      method: 'GET',
      timeoutMs: 12_000,
      retries: 1,
      signal,
      fetchImpl,
      allowedOrigins: GITHUB_RAW_ORIGINS,
    });
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) {
      throw new Error(
        `Could not find "${target.lockfilePath}" on branch "${resolvedRef}" in ${target.owner}/${target.repo}.`,
      );
    }
    throw err;
  }

  const contentLengthHeader = response.headers?.get?.('content-length');
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_LOCKFILE_BYTES) {
      throw new Error(
        `Remote lockfile exceeds the 15 MB size limit (${(contentLength / (1024 * 1024)).toFixed(1)} MB).`,
      );
    }
  }

  const rawText = await response.text();
  if (new TextEncoder().encode(rawText).byteLength > MAX_LOCKFILE_BYTES) {
    throw new Error('Remote lockfile exceeds the 15 MB size limit.');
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
