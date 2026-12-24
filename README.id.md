# @djong/http

Klien HTTP modern tanpa dependensi yang dibangun di atas native `fetch` untuk Node.js 22+, Deno, Bun, dan browser.

[English](./README.md)

## Fitur

- Tanpa dependensi runtime maupun development (pure ESM di atas native `fetch`).
- Enkode permintaan dan dekode respons JSON otomatis (`json`, `text`, `bytes`, `stream`).
- Serialisasi parameter query termasuk kunci array berulang.
- Timeout yang dapat dikonfigurasi (`TimeoutError`) serta retry dengan exponential backoff, jitter, dan dukungan header `Retry-After` pada status `429`/`503`.
- Circuit breaker tiga status (`closed`, `open`, `half-open`) dengan `CircuitOpenError`.
- Interceptor permintaan dan respons (`useRequest`, `useResponse`) dengan fungsi unsubscribe.
- Proteksi SSRF opt-in (`ssrfGuard: true` dan `assertSafeUrl`) yang memblokir skema non-HTTP(S), loopback, jaringan privat RFC 1918, endpoint metadata cloud, IPv4 tersamar (shorthand/oktal/heksadesimal/integer), serta alamat IPv6 privat dan IPv4-mapped.
- Batas ukuran respons (`maxResponseBytes`) untuk mencegah DoS pada respons `Content-Length` maupun chunked stream.
- Penolakan injeksi header CRLF/NUL serta redaksi otomatis header `Authorization` dan `Cookie` pada `HttpError`.
- Deklarasi TypeScript lengkap.

## Instalasi

```bash
npm install @djong/http
```

## Penggunaan Singkat

```js
import { createHttp, http } from '@djong/http';

// Permintaan langsung menggunakan klien bawaan
const res = await http.get('https://api.example.com/status');
console.log(res.status, res.data);

// Instance klien terkonfigurasi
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

## Interceptor

```js
const removeAuth = api.useRequest((req) => {
  req.headers.Authorization = `Bearer ${process.env.API_TOKEN}`;
  return req;
});

api.useResponse((res) => {
  console.log(`${res.status} ${res.url}`);
  return res;
});

// Menghapus interceptor jika tidak lagi diperlukan:
removeAuth();
```

## Proteksi SSRF

Aktifkan `ssrfGuard: true` saat memanggil URL dari input pengguna atau sumber tidak tepercaya. Nilai bawaannya `false` demi kemudahan pengembangan lokal.

```js
import { createHttp, assertSafeUrl } from '@djong/http';

// Validasi URL mandiri
assertSafeUrl('https://api.github.com'); // mengembalikan objek URL
assertSafeUrl('http://169.254.169.254/latest/meta-data/'); // melempar SsrfError

// Penerapan pada klien (turut memvalidasi target redirect Location)
const safeClient = createHttp({ ssrfGuard: true, timeoutMs: 5000 });
await safeClient.get(userProvidedUrl);
```

## Penanganan Error

Seluruh kelas error diekspor dari `@djong/http`:

- `HttpError`: Respons non-2xx atau pelanggaran batas ukuran respons (`code: 'ERR_RESPONSE_TOO_LARGE'`). Header sensitif (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`) otomatis disamarkan menjadi `[REDACTED]` pada `headers`, `requestHeaders`, `toJSON()`, dan `toString()`.
- `TimeoutError`: Permintaan melebihi `timeoutMs`.
- `SsrfError`: URL diblokir oleh `assertSafeUrl` atau `ssrfGuard: true`.
- `CircuitOpenError`: Permintaan ditolak cepat karena circuit breaker sedang terbuka.

## Referensi API

### `createHttp(config)`

| Opsi | Tipe | Bawaan | Deskripsi |
| --- | --- | --- | --- |
| `baseUrl` | `string` | `undefined` | URL dasar untuk path relatif |
| `headers` | `Record<string, string> \| Headers` | `{}` | Header permintaan bawaan |
| `timeoutMs` | `number` | `30000` | Batas waktu dalam milidetik (`0` menonaktifkan) |
| `retries` | `number` | `0` | Jumlah percobaan ulang untuk kegagalan sementara |
| `retryDelayMs` | `number` | `250` | Jeda dasar exponential backoff dalam milidetik |
| `retryOn` | `number[]` | `[408, 429, 500, 502, 503, 504]` | Kode status HTTP yang dicoba ulang |
| `jitter` | `boolean` | `true` | Menambahkan jitter acak pada jeda backoff |
| `ssrfGuard` | `boolean` | `false` | Memvalidasi URL dan redirect terhadap aturan SSRF |
| `maxResponseBytes` | `number` | `undefined` | Batas maksimum ukuran body respons dalam byte |
| `circuitBreaker` | `{ failureThreshold?: number, cooldownMs?: number }` | `undefined` | Mengaktifkan circuit breaker |
| `fetch` | `typeof fetch` | `globalThis.fetch` | Implementasi `fetch` kustom |

### Metode Klien

- `client.request(options)`
- `client.get(path, opts?)`
- `client.post(path, body?, opts?)`
- `client.put(path, body?, opts?)`
- `client.patch(path, body?, opts?)`
- `client.delete(path, opts?)`
- `client.useRequest(fn)` -> `unsubscribe()`
- `client.useResponse(fn)` -> `unsubscribe()`
- `client.circuitState` -> `'closed' | 'open' | 'half-open' | 'disabled'`

## Lisensi

MIT
