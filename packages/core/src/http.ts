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
  timeoutMs?: number;
  retries?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  allowedOrigins?: ReadonlySet<string>;
}

export function assertAllowedUpstreamUrl(
  rawUrl: string,
  allowedOrigins: ReadonlySet<string> = GLOBAL_ALLOWED_ORIGINS,
): URL {
  const url = new URL(rawUrl);
  if (url.protocol !== 'https:') {
    throw new Error(`Blocked non-HTTPS upstream request: ${url.protocol}`);
  }
  if (!GLOBAL_ALLOWED_ORIGINS.has(url.origin) || !allowedOrigins.has(url.origin)) {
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

export async function fetchWithRetry(
  rawUrl: string,
  options: FetchJsonOptions = {},
): Promise<Response> {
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
      const response = await fetchImpl(url.toString(), {
        method,
        body,
        headers,
        signal: controller.signal,
      });

      clearTimeout(timer);
      signal?.removeEventListener('abort', onParentAbort);

      if (!response.ok) {
        const retryAfterMs = parseRetryAfter(response.headers?.get?.('Retry-After') ?? null);
        const err = new HttpError(
          response.status,
          `Upstream returned HTTP ${response.status}`,
          retryAfterMs,
        );
        if (attempt < retries && isRetryableStatus(response.status)) {
          attempt++;
          const backoff = retryAfterMs ?? Math.min(400 * Math.pow(2, attempt - 1), 3000);
          await sleep(backoff, signal);
          continue;
        }
        throw err;
      }

      return response;
    } catch (error) {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onParentAbort);

      if (signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }

      if (error instanceof HttpError) {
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

export async function fetchJsonWithRetry<T>(
  rawUrl: string,
  options: FetchJsonOptions = {},
): Promise<T> {
  const response = await fetchWithRetry(rawUrl, options);
  return (await response.json()) as T;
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
