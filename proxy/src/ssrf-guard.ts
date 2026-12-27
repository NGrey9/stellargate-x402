import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * Strict SSRF Guard for StellarGate x402 API & Webhook Endpoints.
 *
 * Defends against:
 * - Non-HTTPS protocols (`file:`, `gopher:`, `ftp:`, `http:` in production)
 * - Credential-in-URL smuggling (`https://user:pass@host`)
 * - Loopback, RFC1918 private, link-local, CGNAT, cloud metadata (`169.254.169.254`, `fd00:ec2::254`)
 * - IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`, `::ffff:7f00:1`, `::ffff:a9fe:a9fe`)
 * - Obfuscated integer / hex / octal IPv4 literals (`2130706433`, `0x7f000001`, `0177.0.0.1`)
 * - DNS rebinding / dual-stack internal resolution & unsafe 3xx redirect hops
 */

export interface SsrfGuardOptions {
  /** Strictly opt-in for local E2E test servers ONLY. Default: false (production enforces HTTPS + public IP). */
  allowLoopbackForLocalTest?: boolean;
  /** Optional explicit host allowlist (exact lowercase hostnames). */
  allowedHosts?: readonly string[];
  /** Custom DNS resolver override for deterministic unit tests. */
  resolveHost?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
}

export interface SsrfValidationResult {
  allowed: boolean;
  normalizedUrl?: string;
  hostname?: string;
  reason?: string;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.internal',
  'instance-data',
]);

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.corp', '.lan'];

/**
 * Parses IPv4 dotted-quad into 32-bit unsigned integer, or null if not valid IPv4.
 */
function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = (value * 256) + octet;
  }
  return value >>> 0;
}

function inCidrV4(ipInt: number, baseIp: string, prefixBits: number): boolean {
  const baseInt = ipv4ToUint32(baseIp);
  if (baseInt === null) return false;
  const mask = prefixBits === 0 ? 0 : (0xffff_ffff << (32 - prefixBits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

/**
 * Returns true if an IPv4 address is private, loopback, link-local, CGNAT, multicast, or reserved.
 */
export function isPrivateOrReservedIpv4(ip: string): boolean {
  const n = ipv4ToUint32(ip);
  if (n === null) return true;
  return (
    inCidrV4(n, '0.0.0.0', 8) || // Current network / unspecified
    inCidrV4(n, '10.0.0.0', 8) || // RFC1918 private
    inCidrV4(n, '100.64.0.0', 10) || // RFC6598 CGNAT
    inCidrV4(n, '127.0.0.0', 8) || // Loopback
    inCidrV4(n, '169.254.0.0', 16) || // Link-local & AWS/GCP/Azure metadata (169.254.169.254)
    inCidrV4(n, '172.16.0.0', 12) || // RFC1918 private
    inCidrV4(n, '192.0.0.0', 24) || // IETF protocol assignments
    inCidrV4(n, '192.0.2.0', 24) || // TEST-NET-1
    inCidrV4(n, '192.168.0.0', 16) || // RFC1918 private
    inCidrV4(n, '198.18.0.0', 15) || // Benchmarking
    inCidrV4(n, '198.51.100.0', 24) || // TEST-NET-2
    inCidrV4(n, '203.0.113.0', 24) || // TEST-NET-3
    inCidrV4(n, '224.0.0.0', 4) || // Multicast
    inCidrV4(n, '240.0.0.0', 4) // Reserved / broadcast 255.255.255.255
  );
}

/**
 * Expands an IPv6 literal (including IPv4-mapped forms) to 8 16-bit hex groups.
 */
function expandIpv6(raw: string): number[] | null {
  const clean = raw.replace(/^\[|\]$/g, '').split('%')[0]?.toLowerCase() ?? '';
  if (!clean) return null;

  // Handle embedded dotted IPv4 tail (e.g., ::ffff:127.0.0.1)
  let normalized = clean;
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToUint32(clean.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8) return null;

  const nums: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

/**
 * Returns true if an IPv6 address is loopback, ULA, link-local, multicast, unspecified,
 * AWS IPv6 metadata, or wraps a private/reserved IPv4 address (`::ffff:0:0/96`, `64:ff9b::/96`).
 */
export function isPrivateOrReservedIpv6(ip: string): boolean {
  const g = expandIpv6(ip);
  if (!g) return true;

  const isAllZero = g.every((x) => x === 0);
  const isLoopback = g.slice(0, 7).every((x) => x === 0) && g[7] === 1;
  if (isAllZero || isLoopback) return true;

  // IPv4-mapped ::ffff:a.b.c.d or IPv4-compatible ::a.b.c.d
  const isV4Mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  const isV4Compat = g.slice(0, 6).every((x) => x === 0);
  const isNat64 = g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  if (isV4Mapped || isV4Compat || isNat64) {
    const hi = g[6] ?? 0;
    const lo = g[7] ?? 0;
    const v4 = `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateOrReservedIpv4(v4);
  }

  const first = g[0] ?? 0;
  // fc00::/7 Unique Local Addresses (includes fd00:ec2::254 AWS IPv6 metadata!)
  if ((first & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-local
  if ((first & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((first & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 Documentation
  if (first === 0x2001 && g[1] === 0x0db8) return true;

  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '');
  const version = net.isIP(clean);
  if (version === 4) return isPrivateOrReservedIpv4(clean);
  if (version === 6) return isPrivateOrReservedIpv6(clean);
  return true;
}

function looksLikeObfuscatedIpLiteral(hostname: string): boolean {
  // Single decimal integer (e.g. 2130706433) or hex (0x7f000001) or octal dotted parts (0177.0.0.1)
  if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
    return true;
  }
  const labels = hostname.split('.');
  if (labels.length >= 2 && labels.length <= 4) {
    const allNumericLike = labels.every((l) => /^(?:0x[0-9a-f]+|\d+)$/i.test(l));
    if (allNumericLike && labels.some((l) => /^0x/i.test(l) || (l.length > 1 && l.startsWith('0')))) {
      return true;
    }
  }
  return false;
}

/**
 * Synchronous static URL validation (protocol, credentials, host allowlist, literal IP/metadata checks).
 */
export function validateEndpointUrlSync(
  rawUrl: string,
  options: SsrfGuardOptions = {},
): SsrfValidationResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'INVALID_URL_SYNTAX' };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'URL_CREDENTIALS_FORBIDDEN' };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { allowed: false, reason: 'EMPTY_HOSTNAME' };
  }

  const isLocalLoopback =
    host === '127.0.0.1' || host === '::1' || host === '[::1]' || host === 'localhost';

  if (parsed.protocol !== 'https:') {
    if (options.allowLoopbackForLocalTest && parsed.protocol === 'http:' && isLocalLoopback) {
      return { allowed: true, normalizedUrl: parsed.toString(), hostname: host };
    }
    return { allowed: false, reason: `PROTOCOL_NOT_HTTPS:${parsed.protocol}` };
  }

  if (options.allowedHosts && options.allowedHosts.length > 0) {
    const normalizedAllow = new Set(options.allowedHosts.map((h) => h.toLowerCase()));
    if (!normalizedAllow.has(host)) {
      return { allowed: false, reason: `HOST_NOT_IN_ALLOWLIST:${host}` };
    }
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    if (!(options.allowLoopbackForLocalTest && isLocalLoopback)) {
      return { allowed: false, reason: `BLOCKED_INTERNAL_HOSTNAME:${host}` };
    }
  }

  if (looksLikeObfuscatedIpLiteral(host)) {
    return { allowed: false, reason: `OBFUSCATED_IP_LITERAL:${host}` };
  }

  const unbracketed = host.replace(/^\[|\]$/g, '');
  if (net.isIP(unbracketed) !== 0) {
    if (isPrivateOrReservedIp(unbracketed)) {
      if (!(options.allowLoopbackForLocalTest && isLocalLoopback)) {
        return { allowed: false, reason: `BLOCKED_PRIVATE_OR_RESERVED_IP:${unbracketed}` };
      }
    }
  }

  return { allowed: true, normalizedUrl: parsed.toString(), hostname: host };
}

/**
 * Full async SSRF validation including DNS resolution check on all returned A/AAAA records.
 */
export async function validateEndpointUrl(
  rawUrl: string,
  options: SsrfGuardOptions = {},
): Promise<SsrfValidationResult> {
  const staticCheck = validateEndpointUrlSync(rawUrl, options);
  if (!staticCheck.allowed || !staticCheck.hostname) {
    return staticCheck;
  }

  const host = staticCheck.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    return staticCheck;
  }

  if (options.allowLoopbackForLocalTest && host === 'localhost') {
    return staticCheck;
  }

  const resolver =
    options.resolveHost ??
    ((hostname: string) => dns.lookup(hostname, { all: true, verbatim: true }));

  let records: Array<{ address: string; family: number }>;
  try {
    records = await resolver(host);
  } catch {
    return { allowed: false, reason: `DNS_RESOLUTION_FAILED:${host}` };
  }

  if (!records.length) {
    return { allowed: false, reason: `DNS_EMPTY_RESULT:${host}` };
  }

  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      return {
        allowed: false,
        reason: `DNS_RESOLVED_TO_PRIVATE_IP:${host}->${rec.address}`,
      };
    }
  }

  return staticCheck;
}

/**
 * SSRF-guarded fetch wrapper that validates initial URL and every 3xx redirect target.
 */
export async function ssrfSafeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options: SsrfGuardOptions = {},
  maxRedirects = 3,
): Promise<Response> {
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await validateEndpointUrl(currentUrl, options);
    if (!check.allowed || !check.normalizedUrl) {
      throw new Error(`SSRF_BLOCKED: ${check.reason ?? 'UNKNOWN'}`);
    }

    const res = await fetch(check.normalizedUrl, {
      ...init,
      redirect: 'manual',
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        return res;
      }
      if (hop === maxRedirects) {
        throw new Error('SSRF_BLOCKED: TOO_MANY_REDIRECTS');
      }
      currentUrl = new URL(location, check.normalizedUrl).toString();
      continue;
    }

    return res;
  }

  throw new Error('SSRF_BLOCKED: REDIRECT_LOOP');
}
