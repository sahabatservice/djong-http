/**
 * @fileoverview Error classes and header redaction utilities for @djong/http.
 */

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
]);

/**
 * Converts a Headers instance or plain record into a plain object with
 * lowercase keys, replacing sensitive authentication and cookie header values
 * with `[REDACTED]`.
 *
 * @param {Headers | Record<string, string> | undefined | null} headers - Input headers.
 * @returns {Record<string, string>} Sanitized header dictionary.
 */
export function redactHeaders(headers) {
  /** @type {Record<string, string>} */
  const result = {};
  if (!headers) {
    return result;
  }

  const entries =
    typeof headers.entries === 'function'
      ? headers.entries()
      : Object.entries(headers);

  for (const [rawKey, rawValue] of entries) {
    const key = String(rawKey).toLowerCase();
    result[key] = SENSITIVE_HEADERS.has(key) ? '[REDACTED]' : String(rawValue);
  }

  return result;
}

/**
 * Error thrown when an HTTP response has a non-2xx status code or violates
 * response constraints such as `maxResponseBytes`.
 */
export class HttpError extends Error {
  /**
   * Creates an HttpError instance.
   *
   * @param {string} message - Human-readable error description.
   * @param {object} [details] - Structured error metadata.
   * @param {number} [details.status=0] - HTTP response status code.
   * @param {string} [details.statusText=''] - HTTP response status text.
   * @param {string} [details.url=''] - Request URL.
   * @param {string} [details.method='GET'] - HTTP method.
   * @param {unknown} [details.body] - Parsed or raw response body.
   * @param {Headers | Record<string, string>} [details.headers] - Response headers.
   * @param {Headers | Record<string, string>} [details.requestHeaders] - Request headers.
   * @param {string} [details.code] - Optional machine-readable error code.
   * @param {unknown} [details.cause] - Underlying error cause.
   */
  constructor(message, details = {}) {
    super(message, details.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = 'HttpError';
    /** @type {number} */
    this.status = details.status ?? 0;
    /** @type {string} */
    this.statusText = details.statusText ?? '';
    /** @type {string} */
    this.url = details.url ?? '';
    /** @type {string} */
    this.method = details.method ?? 'GET';
    /** @type {unknown} */
    this.body = details.body;
    /** @type {Record<string, string>} */
    this.headers = redactHeaders(details.headers);
    /** @type {Record<string, string> | undefined} */
    this.requestHeaders = details.requestHeaders
      ? redactHeaders(details.requestHeaders)
      : undefined;
    if (details.code) {
      /** @type {string} */
      this.code = details.code;
    }
  }

  /**
   * Serializes the error to a plain JSON-safe object with sensitive headers redacted.
   *
   * @returns {Record<string, unknown>} JSON representation of the error.
   */
  toJSON() {
    /** @type {Record<string, unknown>} */
    const json = {
      name: this.name,
      message: this.message,
      status: this.status,
      statusText: this.statusText,
      url: this.url,
      method: this.method,
      body: this.body,
      headers: redactHeaders(this.headers),
    };
    if (this.requestHeaders) {
      json.requestHeaders = redactHeaders(this.requestHeaders);
    }
    if (this.code) {
      json.code = this.code;
    }
    return json;
  }

  /**
   * Formats the error as a concise string without exposing sensitive headers.
   *
   * @returns {string} Formatted error string.
   */
  toString() {
    const statusPart = this.status
      ? ` (${this.status}${this.statusText ? ` ${this.statusText}` : ''})`
      : '';
    return `${this.name} [${this.method} ${this.url}]${statusPart}: ${this.message}`;
  }
}

/**
 * Error thrown when an HTTP request exceeds its configured timeout.
 */
export class TimeoutError extends Error {
  /**
   * Creates a TimeoutError instance.
   *
   * @param {string} message - Human-readable timeout message.
   * @param {object} [details] - Structured timeout metadata.
   * @param {string} [details.url=''] - Request URL.
   * @param {string} [details.method='GET'] - HTTP method.
   * @param {number} [details.timeoutMs=0] - Configured timeout in milliseconds.
   * @param {unknown} [details.cause] - Underlying abort error cause.
   */
  constructor(message, details = {}) {
    super(message, details.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = 'TimeoutError';
    /** @type {string} */
    this.url = details.url ?? '';
    /** @type {string} */
    this.method = details.method ?? 'GET';
    /** @type {number} */
    this.timeoutMs = details.timeoutMs ?? 0;
  }
}

/**
 * Error thrown when a target URL is blocked by the SSRF guard.
 */
export class SsrfError extends Error {
  /**
   * Creates an SsrfError instance.
   *
   * @param {string} message - Human-readable SSRF rejection reason.
   * @param {object} [details] - Structured SSRF metadata.
   * @param {string} [details.url=''] - Blocked URL.
   * @param {string} [details.reason=''] - Machine-readable rejection reason.
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'SsrfError';
    /** @type {string} */
    this.url = details.url ?? '';
    /** @type {string} */
    this.reason = details.reason ?? '';
  }
}

/**
 * Error thrown when the circuit breaker is open and rejects a request fast.
 */
export class CircuitOpenError extends Error {
  /**
   * Creates a CircuitOpenError instance.
   *
   * @param {string} message - Human-readable circuit breaker message.
   * @param {object} [details] - Structured circuit metadata.
   * @param {string} [details.url=''] - Request URL.
   * @param {string} [details.method='GET'] - HTTP method.
   * @param {number} [details.retryAfterMs=0] - Remaining cooldown in milliseconds.
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'CircuitOpenError';
    /** @type {string} */
    this.url = details.url ?? '';
    /** @type {string} */
    this.method = details.method ?? 'GET';
    /** @type {number} */
    this.retryAfterMs = details.retryAfterMs ?? 0;
  }
}
