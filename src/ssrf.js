/**
 * @fileoverview SSRF (Server-Side Request Forgery) URL validation guard.
 */

import { SsrfError } from './errors.js';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

/**
 * Parses a single IPv4 numeric part in decimal, octal (leading 0), or
 * hexadecimal (0x prefix).
 *
 * @param {string} part - Numeric segment of an IPv4 address.
 * @returns {number | null} Parsed non-negative integer, or null if invalid.
 */
function parseIpv4Part(part) {
  if (!part || part.length === 0) {
    return null;
  }
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    return Number.parseInt(part.slice(2), 16);
  }
  if (/^0[0-7]+$/.test(part)) {
    return Number.parseInt(part, 8);
  }
  if (/^(0|[1-9][0-9]*)$/.test(part)) {
    return Number.parseInt(part, 10);
  }
  return null;
}

/**
 * Parses a standard, shorthand, octal, hex, or integer IPv4 address into an
 * unsigned 32-bit integer.
 *
 * @param {string} host - Hostname candidate to parse as IPv4.
 * @returns {number | null} Unsigned 32-bit IPv4 integer, or null if not IPv4.
 */
function parseIpv4(host) {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) {
    return null;
  }

  /** @type {number[]} */
  const nums = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null || !Number.isSafeInteger(parsed) || parsed < 0) {
      return null;
    }
    nums.push(parsed);
  }

  if (nums.length === 1) {
    if (nums[0] > 0xffffffff) return null;
    return nums[0] >>> 0;
  }

  if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xffffff) return null;
    return ((nums[0] << 24) | nums[1]) >>> 0;
  }

  if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    return ((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0;
  }

  if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff) {
    return null;
  }
  return ((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
}

/**
 * Checks whether an unsigned 32-bit IPv4 address falls inside a private,
 * loopback, link-local, metadata, multicast, or reserved range.
 *
 * @param {number} ip - Unsigned 32-bit IPv4 integer.
 * @returns {boolean} True if the address must be blocked.
 */
function isBlockedIpv4(ip) {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  // 0.0.0.0/8 ("this" network)
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) return true;
  // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (Link-local & Cloud Metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF Protocol Assignments)
  if (a === 192 && b === 0 && c === 0) return true;
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (Benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved / Broadcast)
  if (a >= 224) return true;

  return false;
}

/**
 * Parses an IPv6 literal (with or without brackets) into eight 16-bit groups.
 * Supports `::` zero-compression and embedded IPv4 suffixes.
 *
 * @param {string} raw - IPv6 address string.
 * @returns {number[] | null} Array of eight 16-bit integers, or null if invalid.
 */
function parseIpv6(raw) {
  let addr = raw;
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  const zoneIndex = addr.indexOf('%');
  if (zoneIndex !== -1) {
    addr = addr.slice(0, zoneIndex);
  }
  if (!addr.includes(':')) {
    return null;
  }

  // Handle embedded IPv4 suffix (e.g., ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const ipv4 = parseIpv4(tail);
    if (ipv4 === null) return null;
    const high = ((ipv4 >>> 16) & 0xffff).toString(16);
    const low = (ipv4 & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon)}:${high}:${low}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) {
    return null;
  }

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];

  if (halves.length === 1 && left.length !== 8) {
    return null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 0) {
    return null;
  }

  /** @type {number[]} */
  const groups = [];
  for (const part of left) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
    groups.push(Number.parseInt(part, 16));
  }
  for (let i = 0; i < missing; i += 1) {
    groups.push(0);
  }
  for (const part of right) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
    groups.push(Number.parseInt(part, 16));
  }

  return groups.length === 8 ? groups : null;
}

/**
 * Checks whether a parsed 8-group IPv6 address is loopback, unspecified,
 * unique-local, link-local, multicast, or maps to a blocked IPv4 address.
 *
 * @param {number[]} g - Eight 16-bit IPv6 groups.
 * @returns {boolean} True if the IPv6 address must be blocked.
 */
function isBlockedIpv6(g) {
  const allZeroPrefix =
    g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;

  // Unspecified (::) and Loopback (::1)
  if (allZeroPrefix && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) {
    return true;
  }

  // IPv4-mapped (::ffff:0:0/96)
  if (allZeroPrefix && g[5] === 0xffff) {
    const ipv4 = ((g[6] << 16) | g[7]) >>> 0;
    return isBlockedIpv4(ipv4);
  }

  // IPv4-compatible (::/96)
  if (allZeroPrefix && g[5] === 0 && (g[6] !== 0 || g[7] !== 0)) {
    const ipv4 = ((g[6] << 16) | g[7]) >>> 0;
    return isBlockedIpv4(ipv4);
  }

  // NAT64 well-known prefix (64:ff9b::/96)
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    const ipv4 = ((g[6] << 16) | g[7]) >>> 0;
    return isBlockedIpv4(ipv4);
  }

  // Unique Local Address (fc00::/7)
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // Link-Local (fe80::/10)
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  // Deprecated Site-Local (fec0::/10)
  if ((g[0] & 0xffc0) === 0xfec0) return true;
  // Multicast (ff00::/8)
  if ((g[0] & 0xff00) === 0xff00) return true;

  return false;
}

/**
 * Extracts the raw authority host substring from a URL string before WHATWG
 * URL normalization, to guard against non-standard host encodings.
 *
 * @param {string} rawUrl - Raw URL string.
 * @returns {string | null} Extracted host without port or userinfo, or null.
 */
function extractRawHost(rawUrl) {
  const match = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/.exec(rawUrl);
  if (!match) return null;
  let authority = match[1];
  const atIndex = authority.lastIndexOf('@');
  if (atIndex !== -1) {
    authority = authority.slice(atIndex + 1);
  }
  if (authority.startsWith('[')) {
    const endBracket = authority.indexOf(']');
    return endBracket !== -1 ? authority.slice(0, endBracket + 1) : authority;
  }
  const colonIndex = authority.indexOf(':');
  return colonIndex !== -1 ? authority.slice(0, colonIndex) : authority;
}

/**
 * Validates that a URL is safe for outbound server-side HTTP requests.
 * Blocks non-HTTP(S) schemes, loopback addresses, RFC 1918 private networks,
 * cloud metadata endpoints, shorthand/octal/hex IPv4 representations, and
 * private/loopback/IPv4-mapped IPv6 addresses.
 *
 * @param {string | URL} input - Target URL to validate.
 * @returns {URL} The validated URL instance.
 * @throws {SsrfError} When the URL is invalid or resolves to a blocked target.
 */
export function assertSafeUrl(input) {
  const rawString = input instanceof URL ? input.href : String(input);

  /** @type {URL} */
  let parsed;
  try {
    parsed = input instanceof URL ? input : new URL(rawString);
  } catch {
    throw new SsrfError(`Invalid URL blocked by SSRF guard: ${rawString}`, {
      url: rawString,
      reason: 'INVALID_URL',
    });
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfError(
      `Disallowed URL scheme "${parsed.protocol}" blocked by SSRF guard`,
      { url: parsed.href, reason: 'DISALLOWED_SCHEME' },
    );
  }

  const normalizedHost = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!normalizedHost) {
    throw new SsrfError('Empty hostname blocked by SSRF guard', {
      url: parsed.href,
      reason: 'EMPTY_HOST',
    });
  }

  if (
    BLOCKED_HOSTNAMES.has(normalizedHost) ||
    normalizedHost.endsWith('.localhost') ||
    normalizedHost.endsWith('.internal')
  ) {
    throw new SsrfError(`Blocked hostname "${normalizedHost}"`, {
      url: parsed.href,
      reason: 'BLOCKED_HOSTNAME',
    });
  }

  // Check both the parsed hostname and raw host to catch octal/hex/shorthand forms
  const candidates = [normalizedHost];
  const rawHost = extractRawHost(rawString);
  if (rawHost) {
    const cleanRaw = rawHost.toLowerCase().replace(/\.$/, '');
    if (cleanRaw && cleanRaw !== normalizedHost) {
      candidates.push(cleanRaw);
    }
  }

  for (const candidate of candidates) {
    const ipv6 = parseIpv6(candidate);
    if (ipv6 !== null) {
      if (isBlockedIpv6(ipv6)) {
        throw new SsrfError(`Blocked IPv6 address "${candidate}"`, {
          url: parsed.href,
          reason: 'BLOCKED_IPV6',
        });
      }
      continue;
    }

    const ipv4 = parseIpv4(candidate);
    if (ipv4 !== null) {
      if (isBlockedIpv4(ipv4)) {
        throw new SsrfError(`Blocked IPv4 address "${candidate}"`, {
          url: parsed.href,
          reason: 'BLOCKED_IPV4',
        });
      }
    }
  }

  return parsed;
}
