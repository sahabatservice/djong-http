/**
 * @fileoverview Public entrypoint for @djong/http.
 */

import { createHttp } from './client.js';

export { createHttp };
export {
  CircuitOpenError,
  HttpError,
  SsrfError,
  TimeoutError,
  redactHeaders,
} from './errors.js';
export { assertSafeUrl } from './ssrf.js';

/**
 * Default pre-configured HTTP client instance with standard defaults.
 */
export const http = createHttp();
