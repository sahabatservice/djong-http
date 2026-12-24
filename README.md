# @djong/http

Zero-dependency modern HTTP client built on native `fetch` for Node.js 22+, Deno, Bun, and browsers.

[Bahasa Indonesia](./README.id.md)

## Features

- Zero runtime or development dependencies (pure ESM on native `fetch`).
- Automatic JSON request encoding and response decoding (`json`, `text`, `bytes`, `stream`).
- Query parameter serialization including repeated array keys.
- Configurable timeouts (`TimeoutError`) and exponential backoff retries with jitter and `Retry-After` support on `429`/`503`.
- Three-state circuit breaker (`closed`, `open`, `half-open`) with `CircuitOpenError`.
- Request and response interceptors (`useRequest`, `useResponse`) with unsubscribe callbacks.
- Opt-in SSRF protection (`ssrfGuard: true` and `assertSafeUrl`) blocking non-HTTP(S) schemes, loopback, RFC 1918 private networks, cloud metadata endpoints, obfuscated IPv4 (shorthand/octal/hex/integer), and private/IPv4-mapped IPv6 addresses.
- Response size DoS guard (`maxResponseBytes`) enforced on both `Content-Length` and chunked streams.
- CRLF/NUL header injection rejection and automatic redaction of `Authorization` and `Cookie` headers in `HttpError`.
- Full TypeScript declarations included.

## Installation

```bash
npm install @djong/http
```

## Quick Start

```js
import { createHttp, http } from '@djong/http';

// One-off request using the default client
const res = await http.get('https://api.example.com/status');
console.log(res.status, res.data);

// Configured client instance
const api = createHttp({
  baseUrl: 'https://api.example.com/v1',
  headers: { Accept: 'application/json' },
  timeoutMs: 10_000,
  retries: 3,
  retryDelayMs: 250,
  jitter: true,
  maxResponseBytes: 5 * 1024 * 1024,
  circuitBreaker: { failureThreshold: 5, cooldownMs: 30_000 },
});

const users = await api.get('/users', { params: { page: 1, tag: ['core', 'active'] } });
const created = await api.post('/users', { name: 'Ada' });
```

## Interceptors

```js
const removeAuth = api.useRequest((req) => {
  req.headers.Authorization = `Bearer ${process.env.API_TOKEN}`;
  return req;
});

api.useResponse((res) => {
  console.log(`${res.status} ${res.url}`);
  return res;
});

// Later, if needed:
removeAuth();
```

## SSRF Protection

Enable `ssrfGuard: true` whenever requesting user-supplied or untrusted URLs. It defaults to `false` for local development convenience.

```js
import { createHttp, assertSafeUrl, SsrfError } from '@djong/http';

// Standalone URL validation
assertSafeUrl('https://api.github.com'); // returns URL
assertSafeUrl('http://169.254.169.254/latest/meta-data/'); // throws SsrfError

// Client-level enforcement (also validates redirect Location targets)
const safeClient = createHttp({ ssrfGuard: true, timeoutMs: 5000 });
await safeClient.get(userProvidedUrl);
```

## Error Handling

All error classes are exported from `@djong/http`:

- `HttpError`: Non-2xx responses or response limit violations (`code: 'ERR_RESPONSE_TOO_LARGE'`). Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) are redacted to `[REDACTED]` in `headers`, `requestHeaders`, `toJSON()`, and `toString()`.
- `TimeoutError`: Request exceeded `timeoutMs`.
- `SsrfError`: Target URL was blocked by `assertSafeUrl` or `ssrfGuard: true`.
- `CircuitOpenError`: Request was rejected fast because the circuit breaker is open.

```js
import { HttpError, TimeoutError, SsrfError, CircuitOpenError } from '@djong/http';

try {
  await api.get('/resource');
} catch (err) {
  if (err instanceof HttpError) {
    console.error(err.toJSON());
  } else if (err instanceof TimeoutError) {
    console.error(`Timed out after ${err.timeoutMs}ms`);
  } else if (err instanceof CircuitOpenError) {
    console.error(`Circuit open; retry in ${err.retryAfterMs}ms`);
  } else if (err instanceof SsrfError) {
    console.error(`Blocked URL (${err.reason}): ${err.url}`);
  }
}
```

## API Reference

### `createHttp(config)`

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `baseUrl` | `string` | `undefined` | Base URL prepended to relative paths |
| `headers` | `Record<string, string> \| Headers` | `{}` | Default request headers |
| `timeoutMs` | `number` | `30000` | Request timeout in milliseconds (`0` disables) |
| `retries` | `number` | `0` | Retry count for transient failures |
| `retryDelayMs` | `number` | `250` | Base exponential backoff delay in milliseconds |
| `retryOn` | `number[]` | `[408, 429, 500, 502, 503, 504]` | Retryable HTTP status codes |
| `jitter` | `boolean` | `true` | Apply random jitter to backoff delays |
| `ssrfGuard` | `boolean` | `false` | Validate URLs and redirects against SSRF rules |
| `maxResponseBytes` | `number` | `undefined` | Maximum response body size in bytes |
| `circuitBreaker` | `{ failureThreshold?: number, cooldownMs?: number }` | `undefined` | Enable circuit breaker |
| `fetch` | `typeof fetch` | `globalThis.fetch` | Custom `fetch` implementation |

### Client Methods

- `client.request(options)`
- `client.get(path, opts?)`
- `client.post(path, body?, opts?)`
- `client.put(path, body?, opts?)`
- `client.patch(path, body?, opts?)`
- `client.delete(path, opts?)`
- `client.useRequest(fn)` -> `unsubscribe()`
- `client.useResponse(fn)` -> `unsubscribe()`
- `client.circuitState` -> `'closed' | 'open' | 'half-open' | 'disabled'`

## License

MIT
