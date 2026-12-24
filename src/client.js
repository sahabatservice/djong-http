/**
 * @fileoverview Core HTTP client factory with retries, timeouts, interceptors,
 * response size limits, circuit breaker, CRLF header validation, and SSRF protection.
 */

import {
  CircuitOpenError,
  HttpError,
  TimeoutError,
} from './errors.js';
import { assertSafeUrl } from './ssrf.js';

const DEFAULT_RETRY_ON = [408, 429, 500, 502, 503, 504];
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_RETRY_DELAY_MS = 250;
const MAX_REDIRECTS = 5;
const CRLF_OR_NUL_RE = /[\r\n\0]/;

/**
 * Validates that header names and values do not contain CR, LF, or NUL bytes
 * to prevent HTTP header injection.
 *
 * @param {Headers | Record<string, string> | undefined | null} headers - Headers to validate.
 * @returns {Record<string, string>} Validated plain header record.
 * @throws {TypeError} When a header name or value contains CR, LF, or NUL.
 */
function validateHeaders(headers) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!headers) {
    return out;
  }

  const entries =
    typeof headers.entries === 'function'
      ? headers.entries()
      : Object.entries(headers);

  for (const [rawKey, rawValue] of entries) {
    const key = String(rawKey);
    const value = String(rawValue);
    if (!key || CRLF_OR_NUL_RE.test(key)) {
      throw new TypeError(`Invalid header name: contains CR, LF, or NUL characters`);
    }
    if (CRLF_OR_NUL_RE.test(value)) {
      throw new TypeError(
        `Invalid value for header "${key}": contains CR, LF, or NUL characters`,
      );
    }
    out[key] = value;
  }

  return out;
}

/**
 * Merges two header maps case-insensitively, with override headers taking precedence.
 *
 * @param {Record<string, string>} base - Default headers.
 * @param {Record<string, string>} override - Request-level headers.
 * @returns {Record<string, string>} Merged headers.
 */
function mergeHeaders(base, override) {
  /** @type {Map<string, [string, string]>} */
  const map = new Map();
  for (const [k, v] of Object.entries(base)) {
    map.set(k.toLowerCase(), [k, v]);
  }
  for (const [k, v] of Object.entries(override)) {
    map.set(k.toLowerCase(), [k, v]);
  }
  /** @type {Record<string, string>} */
  const merged = {};
  for (const [k, v] of map.values()) {
    merged[k] = v;
  }
  return merged;
}

/**
 * Checks whether a header record already defines a given header name (case-insensitive).
 *
 * @param {Record<string, string>} headers - Header dictionary.
 * @param {string} name - Header name to look up.
 * @returns {boolean} True if present.
 */
function hasHeader(headers, name) {
  const target = name.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === target);
}

/**
 * Determines whether a request body should be automatically JSON-serialized.
 *
 * @param {unknown} body - Request body candidate.
 * @returns {boolean} True if body is a plain object or array.
 */
function isJsonSerializableBody(body) {
  if (body === null || body === undefined) return false;
  if (typeof body !== 'object') return false;
  if (Array.isArray(body)) return true;
  if (
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body) ||
    (typeof Blob !== 'undefined' && body instanceof Blob) ||
    (typeof FormData !== 'undefined' && body instanceof FormData) ||
    body instanceof URLSearchParams ||
    (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream)
  ) {
    return false;
  }
  const proto = Object.getPrototypeOf(body);
  return proto === Object.prototype || proto === null;
}

/**
 * Resolves a request path against an optional base URL and appends query parameters.
 *
 * @param {string | undefined} baseUrl - Base URL configured on the client.
 * @param {string} path - Relative path or absolute URL.
 * @param {Record<string, unknown> | URLSearchParams | undefined} params - Query parameters.
 * @returns {string} Fully resolved URL string.
 */
function buildUrl(baseUrl, path, params) {
  let target;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(path)) {
    target = new URL(path);
  } else if (baseUrl) {
    const normalizedBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
    const normalizedPath = path.startsWith('/') ? path.slice(1) : path;
    target = new URL(normalizedPath, normalizedBase);
  } else {
    target = new URL(path);
  }

  if (params instanceof URLSearchParams) {
    for (const [k, v] of params.entries()) {
      target.searchParams.append(k, v);
    }
  } else if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null) continue;
      if (Array.isArray(v)) {
        for (const item of v) {
          if (item !== undefined && item !== null) {
            target.searchParams.append(k, String(item));
          }
        }
      } else {
        target.searchParams.append(k, String(v));
      }
    }
  }

  return target.href;
}

/**
 * Parses an HTTP `Retry-After` header value into a delay in milliseconds.
 *
 * @param {string | null} value - Raw Retry-After header value.
 * @returns {number | null} Delay in milliseconds, or null if absent/invalid.
 */
function parseRetryAfterMs(value) {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return Math.max(0, Math.round(Number(trimmed) * 1000));
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    return Math.max(0, dateMs - Date.now());
  }
  return null;
}

/**
 * Delays execution for the specified number of milliseconds, aborting early
 * if the optional AbortSignal fires.
 *
 * @param {number} ms - Milliseconds to sleep.
 * @param {AbortSignal} [signal] - Optional abort signal.
 * @returns {Promise<void>} Resolves after the delay.
 */
function sleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Reads a Fetch Response body into a `Uint8Array` while enforcing an optional
 * maximum byte limit to guard against oversized response payloads.
 *
 * @param {Response} response - Fetch Response object.
 * @param {number | undefined} maxResponseBytes - Maximum allowed body bytes.
 * @param {string} url - Request URL for error context.
 * @param {string} method - HTTP method for error context.
 * @param {Record<string, string>} requestHeaders - Request headers for error context.
 * @returns {Promise<Uint8Array>} Full response body bytes.
 * @throws {HttpError} When the response exceeds `maxResponseBytes`.
 */
async function readBoundedBytes(response, maxResponseBytes, url, method, requestHeaders) {
  const hasLimit =
    typeof maxResponseBytes === 'number' &&
    Number.isFinite(maxResponseBytes) &&
    maxResponseBytes > 0;

  if (hasLimit) {
    const contentLength = response.headers.get('content-length');
    if (contentLength !== null) {
      const declared = Number(contentLength);
      if (Number.isFinite(declared) && declared > maxResponseBytes) {
        try {
          await response.body?.cancel();
        } catch {
          // Ignore cancellation errors on already-closed streams.
        }
        throw new HttpError(
          `Response size (${declared} bytes) exceeds maxResponseBytes (${maxResponseBytes})`,
          {
            status: response.status,
            statusText: response.statusText,
            url,
            method,
            headers: response.headers,
            requestHeaders,
            code: 'ERR_RESPONSE_TOO_LARGE',
          },
        );
      }
    }
  }

  if (!response.body) {
    return new Uint8Array(0);
  }

  const reader = response.body.getReader();
  /** @type {Uint8Array[]} */
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (hasLimit && total > maxResponseBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancellation errors.
        }
        throw new HttpError(
          `Response size exceeds maxResponseBytes (${maxResponseBytes})`,
          {
            status: response.status,
            statusText: response.statusText,
            url,
            method,
            headers: response.headers,
            requestHeaders,
            code: 'ERR_RESPONSE_TOO_LARGE',
          },
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Decodes response bytes according to the requested `responseType` or the
 * response `Content-Type` header.
 *
 * @param {Response} response - Fetch Response object.
 * @param {'json' | 'text' | 'bytes' | 'stream' | undefined} responseType - Desired response type.
 * @param {number | undefined} maxResponseBytes - Maximum allowed body bytes.
 * @param {string} url - Request URL.
 * @param {string} method - HTTP method.
 * @param {Record<string, string>} requestHeaders - Request headers.
 * @returns {Promise<unknown>} Decoded response payload.
 */
async function decodeResponseBody(
  response,
  responseType,
  maxResponseBytes,
  url,
  method,
  requestHeaders,
) {
  if (responseType === 'stream') {
    return response.body;
  }

  const bytes = await readBoundedBytes(
    response,
    maxResponseBytes,
    url,
    method,
    requestHeaders,
  );

  if (responseType === 'bytes') {
    return bytes;
  }

  const text = new TextDecoder().decode(bytes);
  if (responseType === 'text') {
    return text;
  }

  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  const shouldParseJson =
    responseType === 'json' ||
    contentType.includes('application/json') ||
    contentType.includes('+json');

  if (shouldParseJson) {
    if (bytes.byteLength === 0 || response.status === 204 || response.status === 205) {
      return null;
    }
    try {
      return JSON.parse(text);
    } catch (err) {
      if (responseType === 'json') {
        throw new HttpError('Failed to parse JSON response body', {
          status: response.status,
          statusText: response.statusText,
          url,
          method,
          body: text,
          headers: response.headers,
          requestHeaders,
          cause: err,
        });
      }
      return text;
    }
  }

  return text;
}

/**
 * Simple three-state circuit breaker (`closed` -> `open` -> `half-open`).
 */
class CircuitBreaker {
  /**
   * Creates a CircuitBreaker instance.
   *
   * @param {object} options - Circuit breaker configuration.
   * @param {number} [options.failureThreshold=5] - Consecutive failures before opening.
   * @param {number} [options.cooldownMs=30000] - Cooldown duration in milliseconds.
   */
  constructor(options = {}) {
    /** @type {number} */
    this.failureThreshold = options.failureThreshold ?? 5;
    /** @type {number} */
    this.cooldownMs = options.cooldownMs ?? 30_000;
    /** @type {'closed' | 'open' | 'half-open'} */
    this.state = 'closed';
    /** @type {number} */
    this.failureCount = 0;
    /** @type {number} */
    this.openedAt = 0;
  }

  /**
   * Checks whether a request is allowed to proceed, transitioning from `open`
   * to `half-open` once the cooldown period elapses.
   *
   * @param {string} url - Request URL.
   * @param {string} method - HTTP method.
   * @throws {CircuitOpenError} When the circuit is currently open.
   */
  beforeRequest(url, method) {
    if (this.state !== 'open') {
      return;
    }
    const elapsed = Date.now() - this.openedAt;
    if (elapsed >= this.cooldownMs) {
      this.state = 'half-open';
      return;
    }
    const retryAfterMs = this.cooldownMs - elapsed;
    throw new CircuitOpenError(
      `Circuit breaker is open; retry after ${retryAfterMs}ms`,
      { url, method, retryAfterMs },
    );
  }

  /**
   * Records a successful request and closes the circuit.
   */
  onSuccess() {
    this.failureCount = 0;
    this.state = 'closed';
  }

  /**
   * Records a failed request and opens the circuit when the threshold is reached
   * or when a half-open probe fails.
   */
  onFailure() {
    this.failureCount += 1;
    if (this.state === 'half-open' || this.failureCount >= this.failureThreshold) {
      this.state = 'open';
      this.openedAt = Date.now();
    }
  }
}

/**
 * Executes a single fetch attempt with optional timeout and SSRF-safe redirect
 * following.
 *
 * @param {typeof globalThis.fetch} fetchFn - Fetch implementation.
 * @param {string} initialUrl - Target URL.
 * @param {RequestInit} init - Fetch RequestInit options.
 * @param {object} control - Execution control options.
 * @param {number} control.timeoutMs - Timeout in milliseconds.
 * @param {boolean} control.ssrfGuard - Whether SSRF validation is active.
 * @param {AbortSignal} [control.signal] - Optional caller abort signal.
 * @returns {Promise<Response>} Fetch Response.
 */
async function executeFetch(fetchFn, initialUrl, init, control) {
  const { timeoutMs, ssrfGuard, signal: userSignal } = control;
  const controller = new AbortController();
  let timedOut = false;

  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;
  if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
  }

  const onUserAbort = () => {
    controller.abort(userSignal?.reason);
  };
  if (userSignal) {
    if (userSignal.aborted) {
      if (timer) clearTimeout(timer);
      throw userSignal.reason ?? new DOMException('Aborted', 'AbortError');
    }
    userSignal.addEventListener('abort', onUserAbort, { once: true });
  }

  try {
    let currentUrl = initialUrl;
    let redirects = 0;

    while (true) {
      if (ssrfGuard) {
        assertSafeUrl(currentUrl);
      }

      const response = await fetchFn(currentUrl, {
        ...init,
        redirect: ssrfGuard ? 'manual' : (init.redirect ?? 'follow'),
        signal: controller.signal,
      });

      if (
        ssrfGuard &&
        response.status >= 300 &&
        response.status < 400 &&
        response.headers.has('location')
      ) {
        if (redirects >= MAX_REDIRECTS) {
          throw new HttpError(`Exceeded maximum redirects (${MAX_REDIRECTS})`, {
            status: response.status,
            statusText: response.statusText,
            url: currentUrl,
            method: String(init.method ?? 'GET'),
            headers: response.headers,
          });
        }
        const location = response.headers.get('location');
        currentUrl = new URL(location, currentUrl).href;
        redirects += 1;
        continue;
      }

      return response;
    }
  } catch (err) {
    if (timedOut) {
      throw new TimeoutError(
        `Request timed out after ${timeoutMs}ms`,
        {
          url: initialUrl,
          method: String(init.method ?? 'GET'),
          timeoutMs,
          cause: err,
        },
      );
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
    userSignal?.removeEventListener('abort', onUserAbort);
  }
}

/**
 * Creates a configured HTTP client instance backed by native `fetch`.
 *
 * @param {object} [config] - Client configuration options.
 * @param {string} [config.baseUrl] - Base URL prepended to relative request paths.
 * @param {Headers | Record<string, string>} [config.headers] - Default request headers.
 * @param {number} [config.timeoutMs=30000] - Default request timeout in milliseconds.
 * @param {number} [config.retries=0] - Number of retry attempts for transient failures.
 * @param {number} [config.retryDelayMs=250] - Base delay in milliseconds for exponential backoff.
 * @param {number[]} [config.retryOn] - HTTP status codes eligible for retry.
 * @param {boolean} [config.jitter=true] - Whether to apply random jitter to retry backoff.
 * @param {boolean} [config.ssrfGuard=false] - Whether to block private/loopback/metadata URLs.
 * @param {number} [config.maxResponseBytes] - Maximum response body size in bytes.
 * @param {{ failureThreshold?: number, cooldownMs?: number }} [config.circuitBreaker] - Circuit breaker settings.
 * @param {typeof globalThis.fetch} [config.fetch] - Custom fetch implementation.
 * @returns {object} Configured HTTP client with verb methods and interceptor hooks.
 */
export function createHttp(config = {}) {
  const defaultHeaders = validateHeaders(config.headers);
  const baseUrl = config.baseUrl;
  const defaultTimeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const defaultRetries = config.retries ?? 0;
  const defaultRetryDelayMs = config.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS;
  const defaultRetryOn = new Set(config.retryOn ?? DEFAULT_RETRY_ON);
  const defaultJitter = config.jitter ?? true;
  const defaultSsrfGuard = config.ssrfGuard ?? false;
  const defaultMaxResponseBytes = config.maxResponseBytes;
  const fetchFn = config.fetch ?? globalThis.fetch;

  const breaker = config.circuitBreaker
    ? new CircuitBreaker(config.circuitBreaker)
    : null;

  /** @type {Array<(ctx: any) => any>} */
  const requestInterceptors = [];
  /** @type {Array<(res: any) => any>} */
  const responseInterceptors = [];

  /**
   * Registers a request interceptor invoked before each request is sent.
   *
   * @param {(request: object) => object | Promise<object>} fn - Interceptor function.
   * @returns {() => void} Function to remove the interceptor.
   */
  function useRequest(fn) {
    requestInterceptors.push(fn);
    return () => {
      const idx = requestInterceptors.indexOf(fn);
      if (idx !== -1) requestInterceptors.splice(idx, 1);
    };
  }

  /**
   * Registers a response interceptor invoked after each successful response is decoded.
   *
   * @param {(response: object) => object | Promise<object>} fn - Interceptor function.
   * @returns {() => void} Function to remove the interceptor.
   */
  function useResponse(fn) {
    responseInterceptors.push(fn);
    return () => {
      const idx = responseInterceptors.indexOf(fn);
      if (idx !== -1) responseInterceptors.splice(idx, 1);
    };
  }

  /**
   * Executes an HTTP request with interceptors, retries, timeouts, SSRF guard,
   * response size bounds, and circuit breaker protection.
   *
   * @param {object} options - Request options.
   * @param {string} options.url - Relative path or absolute URL.
   * @param {string} [options.method='GET'] - HTTP method.
   * @param {Headers | Record<string, string>} [options.headers] - Request headers.
   * @param {Record<string, unknown> | URLSearchParams} [options.params] - Query parameters.
   * @param {unknown} [options.body] - Request payload.
   * @param {'json' | 'text' | 'bytes' | 'stream'} [options.responseType] - Expected response format.
   * @param {number} [options.timeoutMs] - Per-request timeout override in milliseconds.
   * @param {number} [options.retries] - Per-request retry count override.
   * @param {number} [options.retryDelayMs] - Per-request base retry delay override.
   * @param {number[]} [options.retryOn] - Per-request retryable status codes.
   * @param {boolean} [options.jitter] - Per-request jitter toggle.
   * @param {boolean} [options.ssrfGuard] - Per-request SSRF guard toggle.
   * @param {number} [options.maxResponseBytes] - Per-request max response size override.
   * @param {AbortSignal} [options.signal] - Optional caller AbortSignal.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Decoded HTTP response.
   */
  async function request(options) {
    const reqHeaders = validateHeaders(options.headers);
    let ctx = {
      url: buildUrl(baseUrl, options.url, options.params),
      method: (options.method ?? 'GET').toUpperCase(),
      headers: mergeHeaders(defaultHeaders, reqHeaders),
      body: options.body,
      responseType: options.responseType,
      timeoutMs: options.timeoutMs ?? defaultTimeoutMs,
      retries: options.retries ?? defaultRetries,
      retryDelayMs: options.retryDelayMs ?? defaultRetryDelayMs,
      retryOn: options.retryOn ? new Set(options.retryOn) : defaultRetryOn,
      jitter: options.jitter ?? defaultJitter,
      ssrfGuard: options.ssrfGuard ?? defaultSsrfGuard,
      maxResponseBytes: options.maxResponseBytes ?? defaultMaxResponseBytes,
      signal: options.signal,
    };

    for (const interceptor of requestInterceptors) {
      const updated = await interceptor(ctx);
      if (updated) {
        ctx = updated;
      }
    }

    // Re-validate headers in case a request interceptor mutated them
    ctx.headers = validateHeaders(ctx.headers);

    if (ctx.ssrfGuard) {
      assertSafeUrl(ctx.url);
    }

    if (breaker) {
      breaker.beforeRequest(ctx.url, ctx.method);
    }

    let encodedBody = ctx.body;
    if (isJsonSerializableBody(encodedBody)) {
      encodedBody = JSON.stringify(encodedBody);
      if (!hasHeader(ctx.headers, 'content-type')) {
        ctx.headers['content-type'] = 'application/json';
      }
    }

    const totalAttempts = Math.max(0, ctx.retries) + 1;

    for (let attempt = 0; attempt < totalAttempts; attempt += 1) {
      try {
        const response = await executeFetch(
          fetchFn,
          ctx.url,
          {
            method: ctx.method,
            headers: ctx.headers,
            body:
              ctx.method === 'GET' || ctx.method === 'HEAD'
                ? undefined
                : /** @type {BodyInit | undefined} */ (encodedBody),
          },
          {
            timeoutMs: ctx.timeoutMs,
            ssrfGuard: ctx.ssrfGuard,
            signal: ctx.signal,
          },
        );

        const isRetryableStatus = ctx.retryOn.has(response.status);
        const hasMoreAttempts = attempt < totalAttempts - 1;

        if (!response.ok && isRetryableStatus && hasMoreAttempts) {
          const retryAfterMs =
            response.status === 429 || response.status === 503
              ? parseRetryAfterMs(response.headers.get('retry-after'))
              : null;
          try {
            await response.body?.cancel();
          } catch {
            // Ignore stream cancellation errors.
          }
          const backoff = ctx.retryDelayMs * 2 ** attempt;
          const jittered = ctx.jitter
            ? Math.round(backoff * (0.5 + Math.random() * 0.5))
            : backoff;
          const delayMs = retryAfterMs !== null ? retryAfterMs : jittered;
          await sleep(delayMs, ctx.signal);
          continue;
        }

        if (!response.ok) {
          let errorBody;
          try {
            errorBody = await decodeResponseBody(
              response,
              undefined,
              ctx.maxResponseBytes,
              ctx.url,
              ctx.method,
              ctx.headers,
            );
          } catch (decodeErr) {
            if (decodeErr instanceof HttpError && decodeErr.code === 'ERR_RESPONSE_TOO_LARGE') {
              throw decodeErr;
            }
            errorBody = undefined;
          }

          if (breaker && (response.status >= 500 || isRetryableStatus)) {
            breaker.onFailure();
          }

          throw new HttpError(
            `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`,
            {
              status: response.status,
              statusText: response.statusText,
              url: response.url || ctx.url,
              method: ctx.method,
              body: errorBody,
              headers: response.headers,
              requestHeaders: ctx.headers,
            },
          );
        }

        const data = await decodeResponseBody(
          response,
          ctx.responseType,
          ctx.maxResponseBytes,
          response.url || ctx.url,
          ctx.method,
          ctx.headers,
        );

        if (breaker) {
          breaker.onSuccess();
        }

        let result = {
          status: response.status,
          statusText: response.statusText,
          headers: response.headers,
          data,
          url: response.url || ctx.url,
          ok: response.ok,
        };

        for (const interceptor of responseInterceptors) {
          const updated = await interceptor(result);
          if (updated) {
            result = updated;
          }
        }

        return result;
      } catch (err) {
        const isAbortByUser = ctx.signal?.aborted === true;
        const isNonRetryableError =
          err instanceof HttpError ||
          err.name === 'SsrfError' ||
          err instanceof CircuitOpenError ||
          isAbortByUser;

        const hasMoreAttempts = attempt < totalAttempts - 1;

        if (!isNonRetryableError && hasMoreAttempts) {
          const backoff = ctx.retryDelayMs * 2 ** attempt;
          const delayMs = ctx.jitter
            ? Math.round(backoff * (0.5 + Math.random() * 0.5))
            : backoff;
          await sleep(delayMs, ctx.signal);
          continue;
        }

        if (breaker && !(err instanceof HttpError) && !(err instanceof CircuitOpenError)) {
          breaker.onFailure();
        }

        throw err;
      }
    }

    throw new HttpError('Request failed after exhausting retries', {
      url: ctx.url,
      method: ctx.method,
      requestHeaders: ctx.headers,
    });
  }

  /**
   * Sends an HTTP GET request.
   *
   * @param {string} path - Relative path or absolute URL.
   * @param {object} [opts] - Additional request options.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Response object.
   */
  function get(path, opts = {}) {
    return request({ ...opts, url: path, method: 'GET' });
  }

  /**
   * Sends an HTTP POST request.
   *
   * @param {string} path - Relative path or absolute URL.
   * @param {unknown} [body] - Request body payload.
   * @param {object} [opts] - Additional request options.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Response object.
   */
  function post(path, body, opts = {}) {
    return request({ ...opts, url: path, method: 'POST', body });
  }

  /**
   * Sends an HTTP PUT request.
   *
   * @param {string} path - Relative path or absolute URL.
   * @param {unknown} [body] - Request body payload.
   * @param {object} [opts] - Additional request options.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Response object.
   */
  function put(path, body, opts = {}) {
    return request({ ...opts, url: path, method: 'PUT', body });
  }

  /**
   * Sends an HTTP PATCH request.
   *
   * @param {string} path - Relative path or absolute URL.
   * @param {unknown} [body] - Request body payload.
   * @param {object} [opts] - Additional request options.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Response object.
   */
  function patch(path, body, opts = {}) {
    return request({ ...opts, url: path, method: 'PATCH', body });
  }

  /**
   * Sends an HTTP DELETE request.
   *
   * @param {string} path - Relative path or absolute URL.
   * @param {object} [opts] - Additional request options.
   * @returns {Promise<{ status: number, statusText: string, headers: Headers, data: any, url: string, ok: boolean }>} Response object.
   */
  function del(path, opts = {}) {
    return request({ ...opts, url: path, method: 'DELETE' });
  }

  return {
    request,
    get,
    post,
    put,
    patch,
    delete: del,
    useRequest,
    useResponse,
    /**
     * Returns the current circuit breaker state (`closed`, `open`, `half-open`, or `disabled`).
     *
     * @returns {'closed' | 'open' | 'half-open' | 'disabled'} Current breaker state.
     */
    get circuitState() {
      return breaker ? breaker.state : 'disabled';
    },
  };
}
