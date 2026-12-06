/**
 * SSRF guard + safe fetch for the MCP Server Health Checker Actor.
 * (Hardened baseline shared with the B2B enrichment Actor; extended with POST
 * bodies, per-request headers, SSE early-resolve and the ports 8080/8443.)
 *
 * Threat model: the Actor (and its MCP endpoint) fetches URLs derived from
 * attacker-controlled input. Every hop (initial URL, every redirect, every DNS
 * answer) must resolve to a PUBLIC internet address, otherwise we refuse.
 *
 * Uses Node built-ins only. Redirects are never followed by the transport;
 * `safeFetch` follows them manually and re-validates each hop (the equivalent
 * of fetch(..., { redirect: 'manual' })) so a 302 -> http://127.0.0.1 is refused.
 */
import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';

export const MAX_BODY_BYTES = 1.5 * 1024 * 1024;
export const FETCH_TIMEOUT_MS = 8000;
export const MAX_REDIRECTS = 4;
export const MAX_URL_LENGTH = 2048;
/** Public MCP servers commonly listen on 80/443 or the 8080/8443 alternates. */
export const ALLOWED_PORTS: ReadonlySet<string> = new Set(['80', '443', '8080', '8443']);

export type SsrfReason =
  | 'invalid_url'
  | 'bad_scheme'
  | 'credentials_in_url'
  | 'bad_port'
  | 'blocked_hostname'
  | 'blocked_ip'
  | 'dns_blocked'
  | 'dns_failed';

export class SsrfError extends Error {
  readonly reason: SsrfReason;
  constructor(reason: SsrfReason, detail: string) {
    super(`ssrf_blocked(${reason}): ${detail}`);
    this.name = 'SsrfError';
    this.reason = reason;
  }
}

/* ------------------------------------------------------------------ IPv4 */

/** [base, prefixLength] ranges that are never public unicast. */
const BLOCKED_V4: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function v4ToInt(parts: number[]): number {
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inRange(ip: number, base: string, prefix: number): boolean {
  const b = v4ToInt(base.split('.').map(Number));
  const size = 2 ** (32 - prefix);
  return ip >= b && ip < b + size;
}

export function isBlockedIpv4Int(ip: number): boolean {
  return BLOCKED_V4.some(([base, prefix]) => inRange(ip, base, prefix));
}

/**
 * inet_aton-style parser: decimal (2130706433), hex (0x7f000001), octal
 * (0177.0.0.1), short forms (127.1) and mixed forms.
 * Returns the 32-bit value, `null` if the string is not numeric (a name),
 * or `'invalid'` if it looks numeric but cannot be a valid address.
 */
export function parseLegacyIpv4(host: string): number | null | 'invalid' {
  const h = host.endsWith('.') ? host.slice(0, -1) : host;
  if (!h) return null;
  const parts = h.split('.');
  if (parts.length > 4) return /^[0-9a-fx.]+$/i.test(h) && parts.every(isNumericToken) ? 'invalid' : null;
  if (!parts.every(isNumericToken)) return null;
  const nums: number[] = [];
  for (const p of parts) {
    let n: number;
    if (/^0x/i.test(p)) n = p.length === 2 ? 0 : parseInt(p.slice(2), 16);
    else if (p.length > 1 && p.startsWith('0')) {
      if (/[89]/.test(p)) return 'invalid';
      n = parseInt(p, 8);
    } else n = parseInt(p, 10);
    if (!Number.isFinite(n) || n < 0) return 'invalid';
    nums.push(n);
  }
  const last = nums[nums.length - 1];
  const head = nums.slice(0, -1);
  if (head.some((n) => n > 255)) return 'invalid';
  if (last >= 256 ** (5 - nums.length)) return 'invalid';
  let value = last;
  head.forEach((n, i) => {
    value += n * 256 ** (3 - i);
  });
  return value;
}

function isNumericToken(p: string): boolean {
  return /^0x[0-9a-f]*$/i.test(p) || /^\d+$/.test(p);
}

/* ------------------------------------------------------------------ IPv6 */

/** Expands an IPv6 literal to 8 16-bit groups, or null when malformed. */
export function expandIpv6(input: string): number[] | null {
  let s = input.replace(/^\[|\]$/g, '');
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (!net.isIPv6(s)) return null;
  // embedded IPv4 tail (::ffff:1.2.3.4)
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = tail.split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    s = `${s.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const dbl = s.indexOf('::');
  let groups: string[];
  if (dbl >= 0) {
    const left = s.slice(0, dbl) ? s.slice(0, dbl).split(':') : [];
    const right = s.slice(dbl + 2) ? s.slice(dbl + 2).split(':') : [];
    const fill = 8 - left.length - right.length;
    if (fill < 0) return null;
    groups = [...left, ...Array<string>(fill).fill('0'), ...right];
  } else groups = s.split(':');
  if (groups.length !== 8) return null;
  const out = groups.map((g) => parseInt(g, 16));
  return out.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff) ? null : out;
}

function embeddedV4(hi: number, lo: number): number {
  return ((hi << 16) >>> 0) + lo;
}

export function isBlockedIpv6(ip: string): boolean {
  const g = expandIpv6(ip);
  if (!g) return true;
  const allZeroPrefix = (n: number) => g.slice(0, n).every((x) => x === 0);
  // ::/96 (unspecified, loopback, deprecated IPv4-compatible)
  if (allZeroPrefix(6)) return true;
  // ::ffff:0:0/96 IPv4-mapped -> judge the embedded IPv4
  if (allZeroPrefix(5) && g[5] === 0xffff) return isBlockedIpv4Int(embeddedV4(g[6], g[7]));
  // 64:ff9b::/96 NAT64 -> judge the embedded IPv4
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
    return isBlockedIpv4Int(embeddedV4(g[6], g[7]));
  }
  // 2002::/16 6to4 -> judge the embedded IPv4
  if (g[0] === 0x2002) return isBlockedIpv4Int(embeddedV4(g[1], g[2]));
  // 2001::/32 Teredo, 2001:2::/48 BMWG, 2001:db8::/32 documentation,
  // 2001:10::/28 ORCHID, 2001:20::/28 ORCHIDv2
  if (g[0] === 0x2001) {
    if (g[1] === 0 || g[1] === 0x0db8) return true;
    if (g[1] === 0x0002 && g[2] === 0) return true;
    if ((g[1] & 0xfff0) === 0x0010 || (g[1] & 0xfff0) === 0x0020) return true;
  }
  // Only global unicast 2000::/3 is allowed; this excludes fe80::/10 link-local,
  // fc00::/7 unique-local (fc00:/fd00:), fec0::/10, ff00::/8, ::1 and everything else.
  return (g[0] & 0xe000) !== 0x2000;
}

/* --------------------------------------------------------------- general */

/** True when `ip` (any textual form) is NOT a public unicast address. */
export function isBlockedIp(ip: string): boolean {
  const raw = ip.trim().replace(/^\[|\]$/g, '');
  if (net.isIPv6(raw.split('%')[0])) return isBlockedIpv6(raw);
  if (net.isIPv4(raw)) {
    const legacy = parseLegacyIpv4(raw);
    return typeof legacy === 'number' ? isBlockedIpv4Int(legacy) : true;
  }
  const legacy = parseLegacyIpv4(raw);
  if (typeof legacy === 'number') return isBlockedIpv4Int(legacy);
  return true; // not an IP at all -> fail closed
}

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.localdomain', '.home.arpa', '.lan', '.intranet', '.corp', '.private'];

export function checkHostname(hostname: string): { ok: true } | { ok: false; reason: SsrfReason; detail: string } {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h) return { ok: false, reason: 'blocked_hostname', detail: 'empty host' };
  if (h === 'localhost' || BLOCKED_SUFFIXES.some((s) => h.endsWith(s))) {
    return { ok: false, reason: 'blocked_hostname', detail: h };
  }
  if (h.includes(':')) {
    return net.isIPv6(h.split('%')[0]) && !isBlockedIpv6(h)
      ? { ok: true }
      : { ok: false, reason: 'blocked_ip', detail: h };
  }
  const legacy = parseLegacyIpv4(h);
  if (legacy === 'invalid') return { ok: false, reason: 'blocked_ip', detail: `malformed numeric host ${h}` };
  if (typeof legacy === 'number') {
    return isBlockedIpv4Int(legacy) ? { ok: false, reason: 'blocked_ip', detail: h } : { ok: true };
  }
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)) {
    return { ok: false, reason: 'blocked_hostname', detail: `unsupported host ${h}` };
  }
  return { ok: true };
}

export type UrlCheck = { ok: true; url: URL } | { ok: false; reason: SsrfReason; detail: string };

/** Synchronous structural validation (scheme, creds, port, host/IP literal). */
export function validatePublicUrl(raw: string): UrlCheck {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_URL_LENGTH) {
    return { ok: false, reason: 'invalid_url', detail: 'empty or too long' };
  }
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return { ok: false, reason: 'invalid_url', detail: 'unparseable' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, reason: 'bad_scheme', detail: url.protocol };
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'credentials_in_url', detail: 'userinfo not allowed' };
  }
  if (url.port !== '' && !ALLOWED_PORTS.has(url.port)) {
    return { ok: false, reason: 'bad_port', detail: url.port };
  }
  const host = checkHostname(url.hostname);
  if (!host.ok) return host;
  return { ok: true, url };
}

export type Resolver = (hostname: string) => Promise<string[]>;

export const defaultResolver: Resolver = async (hostname) => {
  const res = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return res.map((r) => r.address);
};

/** Validates a URL and, for names, that every DNS answer is public. */
export async function assertPublicUrl(raw: string, resolver: Resolver = defaultResolver): Promise<URL> {
  const check = validatePublicUrl(raw);
  if (!check.ok) throw new SsrfError(check.reason, check.detail);
  const host = check.url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) || typeof parseLegacyIpv4(host) === 'number') return check.url;
  let addrs: string[];
  try {
    addrs = await resolver(host);
  } catch (e) {
    throw new SsrfError('dns_failed', `${host}: ${(e as Error).message}`);
  }
  if (addrs.length === 0) throw new SsrfError('dns_failed', `${host}: no addresses`);
  const bad = addrs.find((a) => isBlockedIp(a));
  if (bad) throw new SsrfError('dns_blocked', `${host} -> ${bad}`);
  return check.url;
}

/* ------------------------------------------------------------- transport */

export interface TransportRequest {
  url: URL;
  method: string;
  body?: string;
  headers: Record<string, string>;
  maxBytes: number;
  signal: AbortSignal;
}
export interface TransportResponse {
  status: number;
  headers: Record<string, string | undefined>;
  body: Buffer;
  truncated: boolean;
}
export type Transport = (req: TransportRequest) => Promise<TransportResponse>;

/** DNS lookup used at connect time: closes the DNS-rebinding TOCTOU window. */
const guardedLookup: net.LookupFunction = (hostname, options, cb) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err, '', 0);
    const list = addrs as dns.LookupAddress[];
    if (list.length === 0 || list.some((a) => isBlockedIp(a.address))) {
      const e: NodeJS.ErrnoException = new Error(`ssrf_blocked(dns_blocked): ${hostname}`);
      e.code = 'ESSRF';
      return cb(e, '', 0);
    }
    if (options.all) return cb(null, list);
    return cb(null, list[0].address, list[0].family);
  });
};

export const nodeTransport: Transport = (req) =>
  new Promise<TransportResponse>((resolve, reject) => {
    const isHttps = req.url.protocol === 'https:';
    const lib = isHttps ? https : http;
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      fn();
    };
    const r = lib.request(
      {
        protocol: req.url.protocol,
        hostname: req.url.hostname.replace(/^\[|\]$/g, ''),
        port: req.url.port || undefined,
        path: `${req.url.pathname}${req.url.search}`,
        method: req.method,
        headers:
          req.body === undefined ? req.headers : { ...req.headers, 'content-length': String(Buffer.byteLength(req.body)) },
        lookup: guardedLookup,
        signal: req.signal,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        const headers: Record<string, string | undefined> = {};
        for (const [k, v] of Object.entries(res.headers)) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        const done = () =>
          finish(() => resolve({ status: res.statusCode ?? 0, headers, body: Buffer.concat(chunks), truncated }));
        res.on('data', (c: Buffer) => {
          if (settled) return;
          const room = req.maxBytes - total;
          if (c.length >= room) {
            chunks.push(c.subarray(0, room));
            total += room;
            truncated = true;
            res.destroy();
            done();
          } else {
            chunks.push(c);
            total += c.length;
            // Streamable-HTTP servers may keep an SSE stream open: resolve on the first complete data event.
            if ((headers['content-type'] ?? '').includes('text/event-stream') && sseHasCompleteDataEvent(Buffer.concat(chunks).toString('utf8'))) {
              res.destroy();
              done();
            }
          }
        });
        res.on('end', done);
        res.on('error', (e) => finish(() => reject(e)));
      },
    );
    r.on('error', (e) => finish(() => reject(e)));
    r.end(req.body);
  });

/** True once an SSE buffer holds one complete event that carries a non-empty `data:` line. */
export function sseHasCompleteDataEvent(text: string): boolean {
  const events = text.split(/\r?\n\r?\n/);
  if (events.length < 2) return false; // last chunk is an unterminated event
  return events.slice(0, -1).some((ev) => /^data:[ \t]*\S/m.test(ev));
}

/* -------------------------------------------------------------- safeFetch */

export type FetchErrorCode =
  | 'ssrf_blocked'
  | 'timeout'
  | 'too_many_redirects'
  | 'redirect_loop'
  | 'bad_redirect'
  | 'network';

export interface SafeFetchResult {
  ok: boolean;
  url: string;
  finalUrl: string;
  status: number | null;
  contentType: string | null;
  body: string;
  truncated: boolean;
  redirects: string[];
  /** Lower-cased response headers of the final hop (e.g. www-authenticate, mcp-session-id). */
  headers: Record<string, string | undefined>;
  error?: { code: FetchErrorCode; message: string; reason?: SsrfReason };
}

export interface SafeFetchOptions {
  transport?: Transport;
  resolver?: Resolver;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  userAgent?: string;
  /** HTTP method (default GET). Redirects keep method + body (MCP endpoints are POST-only). */
  method?: string;
  body?: string;
  /** Extra request headers. `authorization` is dropped when a redirect leaves the original origin. */
  headers?: Record<string, string>;
  accept?: string;
  /**
   * Absolute epoch-ms deadline shared by every hop (DNS + connect + body) of this
   * fetch AND by sibling fetches given the same value: caps total unbilled time.
   */
  deadlineAt?: number;
}

export const DEFAULT_USER_AGENT = 'MCPServerHealthChecker/1.0 (+protocol-level JSON-RPC probe; never bypasses auth)';
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

function raceTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let t: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    t = setTimeout(() => reject(new Error(label)), Math.max(1, ms));
  });
  return Promise.race([p, timeout]).finally(() => {
    if (t) clearTimeout(t);
  });
}

export async function safeFetch(rawUrl: string, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
  const transport = opts.transport ?? nodeTransport;
  const resolver = opts.resolver ?? defaultResolver;
  const timeoutMs = opts.timeoutMs ?? FETCH_TIMEOUT_MS;
  const maxBytes = Math.min(opts.maxBytes ?? MAX_BODY_BYTES, MAX_BODY_BYTES);
  const maxRedirects = opts.maxRedirects ?? MAX_REDIRECTS;
  const result: SafeFetchResult = {
    ok: false,
    url: rawUrl,
    finalUrl: rawUrl,
    status: null,
    contentType: null,
    body: '',
    truncated: false,
    redirects: [],
    headers: {},
  };
  const seen = new Set<string>();
  let current = rawUrl;
  let originUrl: string | null = null;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    // Per-hop budget: never more than timeoutMs, never past the shared deadline.
    const hopTimeout = Math.min(timeoutMs, opts.deadlineAt === undefined ? Infinity : opts.deadlineAt - Date.now());
    if (hopTimeout <= 0) {
      result.error = { code: 'timeout', message: 'per-domain deadline exceeded' };
      return result;
    }
    let url: URL;
    try {
      // re-validated on EVERY hop; DNS lookup is bounded by the same hop budget
      url = await assertPublicUrl(current, (h) => raceTimeout(resolver(h), hopTimeout, 'dns timeout'));
    } catch (e) {
      const err = e as SsrfError;
      result.error =
        err.reason === 'dns_failed'
          ? { code: 'network', message: err.message, reason: err.reason }
          : { code: 'ssrf_blocked', message: err.message, reason: err.reason };
      return result;
    }
    if (seen.has(url.href)) {
      result.error = { code: 'redirect_loop', message: url.href };
      return result;
    }
    seen.add(url.href);
    if (originUrl === null) originUrl = url.origin;
    result.finalUrl = url.href;

    const ac = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const remaining = Math.min(hopTimeout, opts.deadlineAt === undefined ? Infinity : opts.deadlineAt - Date.now());
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        ac.abort();
        reject(Object.assign(new Error(`timeout after ${Math.max(0, Math.round(remaining))}ms`), { code: 'ETIMEDOUT_SAFEFETCH' }));
      }, Math.max(1, remaining));
    });
    let res: TransportResponse;
    try {
      res = await Promise.race([
        transport({
          url,
          maxBytes,
          method: opts.method ?? 'GET',
          body: opts.body,
          signal: ac.signal,
          headers: {
            'user-agent': opts.userAgent ?? DEFAULT_USER_AGENT,
            accept: opts.accept ?? 'application/json, text/event-stream',
            'accept-encoding': 'identity',
            ...Object.fromEntries(
              Object.entries(opts.headers ?? {})
                .map(([k, v]) => [k.toLowerCase(), v] as const)
                .filter(([k]) => k !== 'authorization' || url.origin === originUrl),
            ),
          },
        }),
        timeout,
      ]);
    } catch (e) {
      const err = e as NodeJS.ErrnoException;
      if (err.code === 'ETIMEDOUT_SAFEFETCH') result.error = { code: 'timeout', message: err.message };
      else if (err.code === 'ESSRF') result.error = { code: 'ssrf_blocked', message: err.message, reason: 'dns_blocked' };
      else result.error = { code: 'network', message: err.code ?? err.message };
      return result;
    } finally {
      if (timer) clearTimeout(timer);
    }

    if (REDIRECT_STATUS.has(res.status)) {
      const loc = res.headers['location'];
      if (!loc) {
        result.status = res.status;
        result.error = { code: 'bad_redirect', message: `HTTP ${res.status} without Location` };
        return result;
      }
      if (hop === maxRedirects) {
        result.status = res.status;
        result.error = { code: 'too_many_redirects', message: `more than ${maxRedirects} redirects` };
        return result;
      }
      let next: string;
      try {
        next = new URL(loc, url).href;
      } catch {
        result.status = res.status;
        result.error = { code: 'bad_redirect', message: 'unparseable Location' };
        return result;
      }
      result.redirects.push(next);
      current = next;
      continue;
    }

    result.status = res.status;
    result.headers = res.headers;
    result.contentType = res.headers['content-type'] ?? null;
    result.body = res.body.subarray(0, maxBytes).toString('utf8');
    result.truncated = res.truncated || res.body.length > maxBytes;
    result.ok = res.status >= 200 && res.status < 300;
    return result;
  }
  result.error = { code: 'too_many_redirects', message: 'redirect budget exhausted' };
  return result;
}
