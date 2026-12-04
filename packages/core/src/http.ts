const GLOBAL_ALLOWED_ORIGINS = new Set([
  'https://api.osv.dev',
  'https://registry.npmjs.org',
  'https://api.github.com',
  'https://raw.githubusercontent.com',
]);

export class HttpError extends Error {
  readonly status: number;
  readonly retryAfterMs?: number;

  constructor(status: number, message: string, retryAfterMs?: number) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

export interface FetchJsonOptions {
  method?: 'GET' | 'POST';
  body?: string;
  headers?: Record<string, string>;
  /** Applies to the whole request, including reading the response body */
  timeoutMs?: number;
  retries?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  allowedOrigins?: ReadonlySet<string>;
  /** Maximum response body size in bytes (default 16 MB) */
  maxBytes?: number;
  /**
   * 'error' (default): never follow redirects.
   * 'same-origin': follow at most 3 redirects that stay on the request's own HTTPS origin.
   */
  redirects?: 'error' | 'same-origin';
}

const MAX_REDIRECTS = 3;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Browsers hide redirect targets from `redirect: 'manual'`, so they need a different path. */
function inBrowser(): boolean {
  return typeof document !== 'undefined';
}

export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

/** A request that violates policy (origin, size). Never retried. */
export class UpstreamPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UpstreamPolicyError';
  }
}

function isAllowedOrigin(origin: string, allowedOrigins?: ReadonlySet<string>): boolean {
  return GLOBAL_ALLOWED_ORIGINS.has(origin) && (!allowedOrigins || allowedOrigins.has(origin));
}

export function assertAllowedUpstreamUrl(
  rawUrl: string,
  allowedOrigins: ReadonlySet<string> = GLOBAL_ALLOWED_ORIGINS,
): URL {
  const url = new URL(rawUrl);
  if (url.protocol !== 'https:') {
    throw new Error(`Blocked non-HTTPS upstream request: ${url.protocol}`);
  }
  if (!isAllowedOrigin(url.origin, allowedOrigins)) {
    throw new Error(`Blocked request to disallowed origin: ${url.origin}`);
  }
  return url;
}

function parseRetryAfter(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(seconds * 1000, 10_000);
  }
  const dateMs = Date.parse(header);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(delta, 10_000);
  }
  return undefined;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

function tooLarge(maxBytes: number): UpstreamPolicyError {
  return new UpstreamPolicyError(
    `Upstream response too large (limit ${Math.round(maxBytes / (1024 * 1024))} MB).`,
  );
}

/** Reads a response body as text, stopping as soon as it exceeds maxBytes or the signal aborts. */
async function readBodyLimited(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
): Promise<string> {
  const declared = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge(maxBytes);

  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) throw tooLarge(maxBytes);
    return text;
  }

  const reader = response.body.getReader();
  const onAbort = () => {
    reader.cancel().catch(() => {});
  };
  signal.addEventListener('abort', onAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (signal.aborted) throw new DOMException('Aborted', 'AbortError');
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw tooLarge(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Runs one request with retries. `consume` reads the response while the attempt's timeout
 * is still active, so a server that stalls mid-body cannot hang the scan.
 */
async function requestWithRetry<T>(
  rawUrl: string,
  options: FetchJsonOptions,
  consume: (response: Response, signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const url = assertAllowedUpstreamUrl(rawUrl, options.allowedOrigins);
  const {
    method = 'GET',
    body,
    headers,
    timeoutMs = 12_000,
    retries = 2,
    signal,
    fetchImpl = fetch,
  } = options;

  const sameOrigin = options.redirects === 'same-origin';
  // In browsers, fetch follows redirects itself and the page's CSP connect-src limits every
  // hop to allowlisted origins; the final URL is checked below. Elsewhere, follow manually.
  const redirectMode: RequestRedirect = !sameOrigin ? 'error' : inBrowser() ? 'follow' : 'manual';
  let currentUrl = url;
  let redirectCount = 0;
  let attempt = 0;

  while (true) {
    if (signal?.aborted) {
      throw new DOMException('Aborted', 'AbortError');
    }

    const controller = new AbortController();
    const onParentAbort = () => controller.abort();
    signal?.addEventListener('abort', onParentAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchImpl(currentUrl.toString(), {
        method,
        body,
        headers,
        // By default never follow redirects: the allowlist applies to every hop.
        redirect: redirectMode,
        signal: controller.signal,
      });

      if (response.url) {
        const finalOrigin = new URL(response.url).origin;
        if (sameOrigin && finalOrigin !== url.origin) {
          throw new UpstreamPolicyError(`Blocked redirect to ${finalOrigin}`);
        }
        if (!isAllowedOrigin(finalOrigin, options.allowedOrigins)) {
          throw new UpstreamPolicyError(`Blocked response from disallowed origin: ${finalOrigin}`);
        }
      }

      if (REDIRECT_STATUSES.has(response.status)) {
        if (!sameOrigin || redirectMode !== 'manual') {
          throw new UpstreamPolicyError(`Blocked redirect (HTTP ${response.status})`);
        }
        const location = response.headers?.get?.('location');
        const next = location ? new URL(location, currentUrl) : undefined;
        if (!next || next.protocol !== 'https:' || next.origin !== url.origin) {
          throw new UpstreamPolicyError(`Blocked redirect to ${next ? next.origin : 'an unknown location'}`);
        }
        if (++redirectCount > MAX_REDIRECTS) {
          throw new UpstreamPolicyError('Too many redirects');
        }
        clearTimeout(timer);
        signal?.removeEventListener('abort', onParentAbort);
        currentUrl = next;
        continue;
      }

      if (!response.ok) {
        const retryAfterMs = parseRetryAfter(response.headers?.get?.('Retry-After') ?? null);
        const err = new HttpError(
          response.status,
          `Upstream returned HTTP ${response.status}`,
          retryAfterMs,
        );
        if (attempt < retries && isRetryableStatus(response.status)) {
          clearTimeout(timer);
          signal?.removeEventListener('abort', onParentAbort);
          attempt++;
          const backoff = retryAfterMs ?? Math.min(400 * Math.pow(2, attempt - 1), 3000);
          await sleep(backoff, signal);
          continue;
        }
        throw err;
      }

      const result = await consume(response, controller.signal);
      clearTimeout(timer);
      signal?.removeEventListener('abort', onParentAbort);
      return result;
    } catch (error) {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onParentAbort);

      if (signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }

      if (error instanceof HttpError || error instanceof UpstreamPolicyError) {
        throw error;
      }

      if (attempt < retries) {
        attempt++;
        const backoff = Math.min(400 * Math.pow(2, attempt - 1), 3000);
        await sleep(backoff, signal);
        continue;
      }

      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
      }

      throw error;
    }
  }
}

/** Returns the response once headers arrive. Prefer fetchTextWithRetry / fetchJsonWithRetry. */
export async function fetchWithRetry(
  rawUrl: string,
  options: FetchJsonOptions = {},
): Promise<Response> {
  return requestWithRetry(rawUrl, options, async (response) => response);
}

/** Fetches a response body as text within the timeout and size limit. */
export async function fetchTextWithRetry(
  rawUrl: string,
  options: FetchJsonOptions = {},
): Promise<string> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  return requestWithRetry(rawUrl, options, (response, signal) =>
    readBodyLimited(response, maxBytes, signal),
  );
}

export async function fetchJsonWithRetry<T>(
  rawUrl: string,
  options: FetchJsonOptions = {},
): Promise<T> {
  return JSON.parse(await fetchTextWithRetry(rawUrl, options)) as T;
}

export async function runWithConcurrency<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<void>,
  signal?: AbortSignal,
): Promise<void> {
  if (items.length === 0) return;
  const limit = Math.max(1, Math.min(concurrency, items.length));
  let cursor = 0;

  const workers = Array.from({ length: limit }, async () => {
    while (cursor < items.length) {
      if (signal?.aborted) return;
      const idx = cursor++;
      const item = items[idx];
      if (item === undefined) return;
      await worker(item, idx);
    }
  });

  await Promise.all(workers);
}
