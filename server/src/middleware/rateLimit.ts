import { isIP } from 'node:net';
import type { Request, Response, NextFunction } from 'express';

// Per-IP fixed-window rate limiter for the public /v1 proxy (#35, item #6).
//
// The /v1 surface authenticates with the unified API key but has no password
// login like the dashboard does, so without this an attacker who can reach the
// server could brute-force the key or flood upstream providers. This caps how
// many requests a single client IP can make per minute and returns a standard
// OpenAI-shaped 429 once the cap is exceeded.
//
// FreeLLMAPI is a single-user tool, so the default ceiling is generous. Tune it
// with PROXY_RATE_LIMIT_RPM (requests per minute per IP); set it to 0 to turn
// rate limiting off entirely.

const WINDOW_MS = 60_000;
const DEFAULT_RPM = 120;
// Hard cap on tracked clients so a flood of distinct source addresses can't
// grow the map without limit or make each request scan it.
export const MAX_TRACKED_IPS = 10_000;

interface WindowState {
  count: number;
  resetAt: number;
}

function expandIPv6(addr: string): number[] | null {
  let tail: number[] = [];
  let head = addr;
  const lastColon = addr.lastIndexOf(':');
  const maybeV4 = addr.slice(lastColon + 1);
  if (maybeV4.includes('.')) {
    if (isIP(maybeV4) !== 4) return null;
    const o = maybeV4.split('.').map(Number);
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    head = addr.slice(0, lastColon + 1);
    if (head.endsWith(':') && !head.endsWith('::')) head = head.slice(0, -1);
  }
  const parse = (part: string) => (part === '' ? [] : part.split(':').map(h => parseInt(h, 16)));
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  const fill = 8 - tail.length - left.length - right.length;
  if (halves.length === 1 ? fill !== 0 : fill < 0) return null;
  const groups = [...left, ...new Array(fill).fill(0), ...right, ...tail];
  return groups.some(g => !Number.isInteger(g) || g < 0 || g > 0xffff) ? null : groups;
}

// One IPv6 /64 is a single subscriber allocation, so key IPv6 clients by their
// /64 prefix; IPv4-mapped IPv6 addresses collapse back to plain IPv4.
export function rateLimitKey(raw: string | undefined): string {
  if (!raw) return 'unknown';
  const addr = raw.split('%')[0];
  if (isIP(addr) !== 6) return addr;
  const g = expandIPv6(addr);
  if (!g) return addr;
  if (g.slice(0, 5).every(x => x === 0) && g[5] === 0xffff) {
    return `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  }
  return `${g.slice(0, 4).map(x => x.toString(16)).join(':')}::/64`;
}

// Fixed-window counters kept in a Map ordered by resetAt: a key is (re)inserted
// at the end whenever its window starts, and every window is WINDOW_MS long, so
// the oldest window is always first. That makes pruning expired entries and
// evicting the oldest one O(1) amortised instead of a full scan.
export class RateWindowStore {
  private readonly windows = new Map<string, WindowState>();

  constructor(private readonly maxEntries = MAX_TRACKED_IPS) {}

  get size(): number {
    return this.windows.size;
  }

  hit(key: string, now: number): WindowState {
    this.pruneExpired(now);

    let state = this.windows.get(key);
    if (!state || now >= state.resetAt) {
      this.windows.delete(key);
      while (this.windows.size >= this.maxEntries) {
        const oldest = this.windows.keys().next().value as string;
        this.windows.delete(oldest);
      }
      state = { count: 0, resetAt: now + WINDOW_MS };
      this.windows.set(key, state);
    }
    state.count += 1;
    return state;
  }

  private pruneExpired(now: number): void {
    for (const [key, value] of this.windows) {
      if (now < value.resetAt) break;
      this.windows.delete(key);
    }
  }
}

function parseLimit(): number {
  const raw = process.env.PROXY_RATE_LIMIT_RPM;
  if (raw === undefined || raw.trim() === '') return DEFAULT_RPM;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return DEFAULT_RPM;
  return Math.floor(n);
}

export function createProxyRateLimiter(rpmLimit?: number) {
  const limit = rpmLimit !== undefined ? Math.floor(Math.max(0, rpmLimit)) : parseLimit();
  const windows = new RateWindowStore();

  return function proxyRateLimit(req: Request, res: Response, next: NextFunction): void {
    if (limit === 0) {
      next();
      return;
    }

    const now = Date.now();
    const state = windows.hit(rateLimitKey(req.ip ?? req.socket.remoteAddress), now);

    res.setHeader('X-RateLimit-Limit', String(limit));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, limit - state.count)));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(state.resetAt / 1000)));

    if (state.count > limit) {
      const retryAfter = Math.max(1, Math.ceil((state.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      res.status(429).json({
        error: {
          message: `Rate limit exceeded: more than ${limit} requests per minute. Retry in ${retryAfter}s.`,
          type: 'rate_limit_error',
        },
      });
      return;
    }

    next();
  };
}

// Per-IP fixed-window rate limiter for the /api/* admin surface.
//
// This is a flood guard, not the brute-force guard: dashboard login already has
// its own per-email lockout (routes/auth.ts), and the admin endpoints that
// re-verify a password — GET /api/keys/export and POST /api/keys/:id/reveal —
// get their own much tighter limiters mounted in app.ts. The broad cap therefore has to clear normal
// dashboard traffic with room to spare. Opening the dashboard fans out across
// keys, health, models, analytics, settings and profiles, and several of those
// poll, so a single user legitimately spends dozens of requests a minute.
//
// Tune with ADMIN_RATE_LIMIT_RPM (requests per minute per IP); 0 disables it.
const ADMIN_DEFAULT_RPM = 600;

function parseAdminLimit(): number {
  const raw = process.env.ADMIN_RATE_LIMIT_RPM;
  if (raw === undefined || raw.trim() === '') return ADMIN_DEFAULT_RPM;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return ADMIN_DEFAULT_RPM;
  return Math.floor(n);
}

export function createAdminRateLimiter(rpm?: number) {
  const limit = rpm !== undefined ? Math.floor(Math.max(0, rpm)) : parseAdminLimit();
  const windows = new RateWindowStore();

  return function adminRateLimit(req: Request, res: Response, next: NextFunction): void {
    if (limit === 0) {
      next();
      return;
    }

    const now = Date.now();
    const state = windows.hit(rateLimitKey(req.ip ?? req.socket.remoteAddress), now);

    res.setHeader('X-RateLimit-Limit', String(limit));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, limit - state.count)));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(state.resetAt / 1000)));

    if (state.count > limit) {
      const retryAfter = Math.max(1, Math.ceil((state.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      res.status(429).json({
        error: {
          message: `Rate limit exceeded: more than ${limit} requests per minute. Retry in ${retryAfter}s.`,
          type: 'rate_limit_error',
        },
      });
      return;
    }

    next();
  };
}
