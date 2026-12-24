/**
 * TypeScript declarations for @djong/http.
 */

export type ResponseType = 'json' | 'text' | 'bytes' | 'stream';

export type CircuitState = 'closed' | 'open' | 'half-open' | 'disabled';

export type QueryParams =
  | Record<string, string | number | boolean | null | undefined | Array<string | number | boolean | null | undefined>>
  | URLSearchParams;

export interface CircuitBreakerConfig {
  /** Number of consecutive failures before opening the circuit. Default: 5. */
  failureThreshold?: number;
  /** Cooldown period in milliseconds before transitioning to half-open. Default: 30000. */
  cooldownMs?: number;
}

export interface HttpClientConfig {
  /** Base URL prepended to relative request paths. */
  baseUrl?: string;
  /** Default request headers. */
  headers?: Headers | Record<string, string>;
  /** Default request timeout in milliseconds. Default: 30000. */
  timeoutMs?: number;
  /** Maximum number of retry attempts on transient failures. Default: 0. */
  retries?: number;
  /** Base delay in milliseconds for exponential backoff. Default: 250. */
  retryDelayMs?: number;
  /** HTTP status codes eligible for retry. Default: [408, 429, 500, 502, 503, 504]. */
  retryOn?: number[];
  /** Apply random jitter to exponential backoff delays. Default: true. */
  jitter?: boolean;
  /** Block private, loopback, link-local, metadata, and non-HTTP(S) URLs. Default: false. */
  ssrfGuard?: boolean;
  /** Maximum allowed response body size in bytes. */
  maxResponseBytes?: number;
  /** Circuit breaker configuration. */
  circuitBreaker?: CircuitBreakerConfig;
  /** Custom fetch implementation. Defaults to globalThis.fetch. */
  fetch?: typeof globalThis.fetch;
}

export interface RequestOptions {
  /** Relative path or absolute URL. */
  url: string;
  /** HTTP method. Default: 'GET'. */
  method?: string;
  /** Request-level headers. */
  headers?: Headers | Record<string, string>;
  /** Query parameters appended to the URL. */
  params?: QueryParams;
  /** Request payload. Plain objects and arrays are automatically JSON-serialized. */
  body?: unknown;
  /** Expected response decoding format. */
  responseType?: ResponseType;
  /** Per-request timeout override in milliseconds. */
  timeoutMs?: number;
  /** Per-request retry count override. */
  retries?: number;
  /** Per-request base retry delay override in milliseconds. */
  retryDelayMs?: number;
  /** Per-request retryable status codes override. */
  retryOn?: number[];
  /** Per-request jitter toggle. */
  jitter?: boolean;
  /** Per-request SSRF guard toggle. */
  ssrfGuard?: boolean;
  /** Per-request maximum response body size in bytes. */
  maxResponseBytes?: number;
  /** Caller AbortSignal for request cancellation. */
  signal?: AbortSignal;
}

export type MethodOptions = Omit<RequestOptions, 'url' | 'method' | 'body'>;

export interface RequestContext {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: unknown;
  responseType?: ResponseType;
  timeoutMs: number;
  retries: number;
  retryDelayMs: number;
  retryOn: Set<number>;
  jitter: boolean;
  ssrfGuard: boolean;
  maxResponseBytes?: number;
  signal?: AbortSignal;
}

export interface HttpResponse<T = unknown> {
  status: number;
  statusText: string;
  headers: Headers;
  data: T;
  url: string;
  ok: boolean;
}

export type RequestInterceptor = (
  request: RequestContext,
) => RequestContext | void | Promise<RequestContext | void>;

export type ResponseInterceptor<T = unknown> = (
  response: HttpResponse<T>,
) => HttpResponse<T> | void | Promise<HttpResponse<T> | void>;

export interface HttpClient {
  request<T = unknown>(options: RequestOptions): Promise<HttpResponse<T>>;
  get<T = unknown>(path: string, opts?: MethodOptions): Promise<HttpResponse<T>>;
  post<T = unknown>(path: string, body?: unknown, opts?: MethodOptions): Promise<HttpResponse<T>>;
  put<T = unknown>(path: string, body?: unknown, opts?: MethodOptions): Promise<HttpResponse<T>>;
  patch<T = unknown>(path: string, body?: unknown, opts?: MethodOptions): Promise<HttpResponse<T>>;
  delete<T = unknown>(path: string, opts?: MethodOptions): Promise<HttpResponse<T>>;
  useRequest(fn: RequestInterceptor): () => void;
  useResponse<T = unknown>(fn: ResponseInterceptor<T>): () => void;
  readonly circuitState: CircuitState;
}

export interface HttpErrorDetails {
  status?: number;
  statusText?: string;
  url?: string;
  method?: string;
  body?: unknown;
  headers?: Headers | Record<string, string>;
  requestHeaders?: Headers | Record<string, string>;
  code?: string;
  cause?: unknown;
}

export class HttpError extends Error {
  status: number;
  statusText: string;
  url: string;
  method: string;
  body: unknown;
  headers: Record<string, string>;
  requestHeaders?: Record<string, string>;
  code?: string;

  constructor(message: string, details?: HttpErrorDetails);
  toJSON(): Record<string, unknown>;
  toString(): string;
}

export class TimeoutError extends Error {
  url: string;
  method: string;
  timeoutMs: number;

  constructor(
    message: string,
    details?: { url?: string; method?: string; timeoutMs?: number; cause?: unknown },
  );
}

export class SsrfError extends Error {
  url: string;
  reason: string;

  constructor(message: string, details?: { url?: string; reason?: string });
}

export class CircuitOpenError extends Error {
  url: string;
  method: string;
  retryAfterMs: number;

  constructor(
    message: string,
    details?: { url?: string; method?: string; retryAfterMs?: number },
  );
}

/**
 * Redacts sensitive authentication and cookie headers from a header collection.
 */
export function redactHeaders(
  headers: Headers | Record<string, string> | undefined | null,
): Record<string, string>;

/**
 * Validates that a URL is safe for outbound server-side HTTP requests.
 * Throws SsrfError for non-HTTP(S) schemes, loopback, private, metadata, or
 * obfuscated IP targets.
 */
export function assertSafeUrl(input: string | URL): URL;

/**
 * Creates a configured HTTP client instance.
 */
export function createHttp(config?: HttpClientConfig): HttpClient;

/**
 * Default pre-configured HTTP client instance.
 */
export const http: HttpClient;
