/**
 * @fileoverview Comprehensive test suite for @djong/http using node:test and a
 * real local node:http server.
 */

import assert from 'node:assert/strict';
import httpServer from 'node:http';
import { after, before, describe, it } from 'node:test';
import {
  CircuitOpenError,
  HttpError,
  SsrfError,
  TimeoutError,
  assertSafeUrl,
  createHttp,
  http,
} from '../src/index.js';

/**
 * Reads the full request body from a Node IncomingMessage.
 *
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request.
 * @returns {Promise<string>} UTF-8 body string.
 */
function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

describe('@djong/http', () => {
  /** @type {import('node:http').Server} */
  let server;
  /** @type {string} */
  let baseUrl;
  /** @type {Map<string, number>} */
  const counters = new Map();

  before(async () => {
    server = httpServer.createServer(async (req, res) => {
      const parsed = new URL(req.url, 'http://127.0.0.1');
      const pathname = parsed.pathname;

      if (pathname === '/echo') {
        const body = await readReqBody(req);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            method: req.method,
            path: pathname,
            query: Object.fromEntries(parsed.searchParams.entries()),
            tags: parsed.searchParams.getAll('tag'),
            headers: req.headers,
            body: body ? JSON.parse(body) : null,
          }),
        );
        return;
      }

      if (pathname === '/text') {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('hello djong');
        return;
      }

      if (pathname === '/bytes') {
        const buf = Buffer.from([0x01, 0x02, 0x03, 0x04, 0xff]);
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(buf);
        return;
      }

      if (pathname === '/stream') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write('chunk-1-');
        res.end('chunk-2');
        return;
      }

      if (pathname === '/slow') {
        const delay = Number(parsed.searchParams.get('ms') ?? 300);
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        }, delay);
        return;
      }

      if (pathname === '/flaky') {
        const key = parsed.searchParams.get('key') ?? 'default';
        const failCount = Number(parsed.searchParams.get('fail') ?? 2);
        const current = (counters.get(key) ?? 0) + 1;
        counters.set(key, current);
        if (current <= failCount) {
          res.writeHead(503, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'temporary outage', attempt: current }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, attempts: current }));
        return;
      }

      if (pathname === '/rate-limit') {
        const key = parsed.searchParams.get('key') ?? 'rl';
        const current = (counters.get(key) ?? 0) + 1;
        counters.set(key, current);
        if (current === 1) {
          res.writeHead(429, {
            'content-type': 'application/json',
            'retry-after': '0.08',
          });
          res.end(JSON.stringify({ error: 'rate limited' }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, attempts: current }));
        return;
      }

      if (pathname === '/always-500') {
        const key = parsed.searchParams.get('key') ?? 'cb';
        const current = (counters.get(key) ?? 0) + 1;
        counters.set(key, current);
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'internal failure', count: current }));
        return;
      }

      if (pathname === '/cb-recover') {
        const key = parsed.searchParams.get('key') ?? 'cb-rec';
        const failCount = Number(parsed.searchParams.get('fail') ?? 2);
        const current = (counters.get(key) ?? 0) + 1;
        counters.set(key, current);
        if (current <= failCount) {
          res.writeHead(502, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad gateway' }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ recovered: true, calls: current }));
        return;
      }

      if (pathname === '/large-known') {
        const payload = 'a'.repeat(2048);
        res.writeHead(200, {
          'content-type': 'text/plain',
          'content-length': String(Buffer.byteLength(payload)),
        });
        res.end(payload);
        return;
      }

      if (pathname === '/large-chunked') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        for (let i = 0; i < 10; i += 1) {
          res.write('x'.repeat(256));
        }
        res.end();
        return;
      }

      if (pathname === '/unauthorized') {
        res.writeHead(401, {
          'content-type': 'application/json',
          'set-cookie': 'session=secret-session-cookie; HttpOnly',
          'x-trace-id': 'trace-123',
        });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      if (pathname === '/no-content') {
        res.writeHead(204);
        res.end();
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('performs GET with query params including arrays', async () => {
    const client = createHttp({ baseUrl });
    const res = await client.get('/echo', {
      params: { page: 2, active: true, skip: undefined, tag: ['a', 'b'] },
    });
    assert.equal(res.status, 200);
    assert.equal(res.ok, true);
    assert.equal(res.data.method, 'GET');
    assert.equal(res.data.query.page, '2');
    assert.equal(res.data.query.active, 'true');
    assert.equal('skip' in res.data.query, false);
    assert.deepEqual(res.data.tags, ['a', 'b']);
  });

  it('performs POST, PUT, PATCH, and DELETE with automatic JSON encoding', async () => {
    const client = createHttp({ baseUrl });

    const postRes = await client.post('/echo', { name: 'djong' });
    assert.equal(postRes.data.method, 'POST');
    assert.deepEqual(postRes.data.body, { name: 'djong' });
    assert.match(postRes.data.headers['content-type'], /application\/json/);

    const putRes = await client.put('/echo', { id: 1, role: 'admin' });
    assert.equal(putRes.data.method, 'PUT');
    assert.deepEqual(putRes.data.body, { id: 1, role: 'admin' });

    const patchRes = await client.patch('/echo', { role: 'editor' });
    assert.equal(patchRes.data.method, 'PATCH');
    assert.deepEqual(patchRes.data.body, { role: 'editor' });

    const delRes = await client.delete('/echo');
    assert.equal(delRes.data.method, 'DELETE');
  });

  it('supports default exported http client with absolute URLs', async () => {
    const res = await http.get(`${baseUrl}/text`, { responseType: 'text' });
    assert.equal(res.status, 200);
    assert.equal(res.data, 'hello djong');
  });

  it('decodes text, bytes, stream, and 204 no-content responses', async () => {
    const client = createHttp({ baseUrl });

    const textRes = await client.get('/text', { responseType: 'text' });
    assert.equal(textRes.data, 'hello djong');

    const bytesRes = await client.get('/bytes', { responseType: 'bytes' });
    assert.ok(bytesRes.data instanceof Uint8Array);
    assert.deepEqual(Array.from(bytesRes.data), [0x01, 0x02, 0x03, 0x04, 0xff]);

    const streamRes = await client.get('/stream', { responseType: 'stream' });
    const reader = streamRes.data.getReader();
    let collected = '';
    const decoder = new TextDecoder();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      collected += decoder.decode(value, { stream: true });
    }
    assert.equal(collected, 'chunk-1-chunk-2');

    const emptyRes = await client.get('/no-content', { responseType: 'json' });
    assert.equal(emptyRes.status, 204);
    assert.equal(emptyRes.data, null);
  });

  it('executes request and response interceptors and supports unsubscribing', async () => {
    const client = createHttp({ baseUrl });
    const removeReq = client.useRequest((req) => {
      req.headers['x-custom-token'] = 'abc123';
      return req;
    });
    const removeRes = client.useResponse((res) => ({
      ...res,
      data: { ...res.data, intercepted: true },
    }));

    const first = await client.get('/echo');
    assert.equal(first.data.headers['x-custom-token'], 'abc123');
    assert.equal(first.data.intercepted, true);

    removeReq();
    removeRes();

    const second = await client.get('/echo');
    assert.equal(second.data.headers['x-custom-token'], undefined);
    assert.equal(second.data.intercepted, undefined);
  });

  it('throws TimeoutError when request exceeds timeoutMs', async () => {
    const client = createHttp({ baseUrl, timeoutMs: 50 });
    await assert.rejects(
      () => client.get('/slow', { params: { ms: 250 } }),
      (err) => {
        assert.ok(err instanceof TimeoutError);
        assert.equal(err.timeoutMs, 50);
        assert.equal(err.method, 'GET');
        return true;
      },
    );
  });

  it('retries transient 503 failures with exponential backoff', async () => {
    const client = createHttp({
      baseUrl,
      retries: 3,
      retryDelayMs: 15,
      jitter: false,
    });
    const res = await client.get('/flaky', {
      params: { key: 'backoff-test', fail: 2 },
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.ok, true);
    assert.equal(res.data.attempts, 3);
  });

  it('honors Retry-After header on 429 responses', async () => {
    const client = createHttp({
      baseUrl,
      retries: 2,
      retryDelayMs: 5,
      jitter: false,
    });
    const start = Date.now();
    const res = await client.get('/rate-limit', { params: { key: 'rl-test' } });
    const elapsed = Date.now() - start;

    assert.equal(res.status, 200);
    assert.equal(res.data.attempts, 2);
    assert.ok(elapsed >= 60, `Expected Retry-After delay >= 60ms, got ${elapsed}ms`);
  });

  it('opens circuit breaker after threshold, fails fast, then recovers via half-open', async () => {
    const client = createHttp({
      baseUrl,
      retries: 0,
      circuitBreaker: { failureThreshold: 2, cooldownMs: 80 },
    });
    assert.equal(client.circuitState, 'closed');

    // First two requests fail with 502 and trip the breaker
    await assert.rejects(
      () => client.get('/cb-recover', { params: { key: 'cb-1', fail: 2 } }),
      HttpError,
    );
    assert.equal(client.circuitState, 'closed');

    await assert.rejects(
      () => client.get('/cb-recover', { params: { key: 'cb-1', fail: 2 } }),
      HttpError,
    );
    assert.equal(client.circuitState, 'open');

    // Immediate call fails fast with CircuitOpenError without hitting server
    await assert.rejects(
      () => client.get('/cb-recover', { params: { key: 'cb-1', fail: 2 } }),
      (err) => {
        assert.ok(err instanceof CircuitOpenError);
        assert.ok(err.retryAfterMs > 0);
        return true;
      },
    );

    // Wait for cooldown to transition to half-open, then succeed and close
    await new Promise((r) => setTimeout(r, 100));
    const recovered = await client.get('/cb-recover', {
      params: { key: 'cb-1', fail: 2 },
    });
    assert.equal(recovered.status, 200);
    assert.equal(recovered.data.recovered, true);
    assert.equal(recovered.data.calls, 3);
    assert.equal(client.circuitState, 'closed');
  });

  it('enforces maxResponseBytes for both Content-Length and chunked responses', async () => {
    const client = createHttp({ baseUrl, maxResponseBytes: 512 });

    await assert.rejects(
      () => client.get('/large-known', { responseType: 'text' }),
      (err) => {
        assert.ok(err instanceof HttpError);
        assert.equal(err.code, 'ERR_RESPONSE_TOO_LARGE');
        return true;
      },
    );

    await assert.rejects(
      () => client.get('/large-chunked', { responseType: 'text' }),
      (err) => {
        assert.ok(err instanceof HttpError);
        assert.equal(err.code, 'ERR_RESPONSE_TOO_LARGE');
        return true;
      },
    );
  });

  it('rejects CRLF header injection in default headers, request headers, and interceptors', async () => {
    assert.throws(
      () => createHttp({ baseUrl, headers: { 'X-Test': 'ok\r\nX-Evil: 1' } }),
      TypeError,
    );

    const client = createHttp({ baseUrl });
    await assert.rejects(
      () => client.get('/echo', { headers: { 'X-Inject': 'val\nInjected: yes' } }),
      TypeError,
    );

    client.useRequest((req) => {
      req.headers['X-Bad'] = 'a\rb';
      return req;
    });
    await assert.rejects(() => client.get('/echo'), TypeError);
  });

  it('redacts Authorization and Cookie headers in HttpError toJSON and toString', async () => {
    const client = createHttp({
      baseUrl,
      headers: {
        Authorization: 'Bearer super-secret-jwt-token',
        Cookie: 'sid=my-secret-cookie',
      },
    });

    await assert.rejects(
      () => client.get('/unauthorized'),
      (err) => {
        assert.ok(err instanceof HttpError);
        assert.equal(err.status, 401);
        assert.equal(err.headers['set-cookie'], '[REDACTED]');
        assert.equal(err.headers['x-trace-id'], 'trace-123');
        assert.equal(err.requestHeaders.authorization, '[REDACTED]');
        assert.equal(err.requestHeaders.cookie, '[REDACTED]');

        const serialized = JSON.stringify(err.toJSON());
        assert.equal(serialized.includes('super-secret-jwt-token'), false);
        assert.equal(serialized.includes('my-secret-cookie'), false);
        assert.equal(serialized.includes('secret-session-cookie'), false);

        const str = err.toString();
        assert.equal(str.includes('super-secret-jwt-token'), false);
        assert.match(str, /HttpError \[GET .+\/unauthorized\] \(401/);
        return true;
      },
    );
  });

  it('blocks non-HTTP(S) schemes and loopback/private IPv4 in assertSafeUrl', () => {
    const blocked = [
      'file:///etc/passwd',
      'ftp://example.com/file',
      'gopher://127.0.0.1:70/',
      'http://localhost/admin',
      'http://sub.localhost/admin',
      'http://127.0.0.1/secret',
      'http://127.0.0.2:8080/',
      'http://0.0.0.0/',
      'http://10.0.0.1/internal',
      'http://172.16.0.1/internal',
      'http://192.168.1.1/router',
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
    ];

    for (const url of blocked) {
      assert.throws(() => assertSafeUrl(url), SsrfError, `Expected SSRF block for ${url}`);
    }
  });

  it('blocks shorthand, octal, hex, and integer IPv4 bypass attempts in assertSafeUrl', () => {
    const obfuscated = [
      'http://127.1/',
      'http://0177.0.0.1/',
      'http://0x7f000001/',
      'http://0x7f.0.0.1/',
      'http://2130706433/',
      'http://0251.0376.0251.0376/',
    ];

    for (const url of obfuscated) {
      assert.throws(() => assertSafeUrl(url), SsrfError, `Expected SSRF block for ${url}`);
    }
  });

  it('blocks IPv6 loopback, ULA, link-local, and IPv4-mapped loopback in assertSafeUrl', () => {
    const blockedIpv6 = [
      'http://[::1]/',
      'http://[::]/',
      'http://[fc00::1]/',
      'http://[fd12:3456:789a::1]/',
      'http://[fe80::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:10.0.0.1]/',
    ];

    for (const url of blockedIpv6) {
      assert.throws(() => assertSafeUrl(url), SsrfError, `Expected SSRF block for ${url}`);
    }
  });

  it('allows public HTTP/HTTPS URLs and enforces ssrfGuard option on client', async () => {
    const safe = assertSafeUrl('https://api.github.com/repos/sahabatservice/djong-http');
    assert.equal(safe.hostname, 'api.github.com');

    const safePublicIp = assertSafeUrl('https://1.1.1.1/dns-query');
    assert.equal(safePublicIp.hostname, '1.1.1.1');

    const guardedClient = createHttp({ baseUrl, ssrfGuard: true });
    await assert.rejects(() => guardedClient.get('/echo'), SsrfError);
  });
});
