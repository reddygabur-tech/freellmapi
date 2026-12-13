import { describe, it, expect, vi, afterEach } from 'vitest';
import type { Request, Response, NextFunction } from 'express';
import {
  MAX_TRACKED_IPS,
  RateWindowStore,
  createAdminRateLimiter,
  createProxyRateLimiter,
  rateLimitKey,
} from '../../middleware/rateLimit.js';

function fakeReq(ip: string): Request {
  return { ip, socket: { remoteAddress: ip } } as unknown as Request;
}

function fakeRes() {
  const res: any = { statusCode: 200, headers: {} as Record<string, string> };
  res.setHeader = (k: string, v: string) => { res.headers[k.toLowerCase()] = v; };
  res.status = (code: number) => { res.statusCode = code; return res; };
  res.json = () => res;
  return res as Response & { statusCode: number; headers: Record<string, string> };
}

function distinctIPv4(i: number): string {
  return `10.${(i >> 16) & 0xff}.${(i >> 8) & 0xff}.${i & 0xff}`;
}

// Count Map entries walked by the store so a regression to scanning the map
// per request shows up deterministically instead of as a flaky timing.
function countIteration(store: RateWindowStore): { visited: number } {
  const map = (store as any).windows as Map<string, unknown>;
  const counter = { visited: 0 };
  const wrap = (name: 'entries' | 'keys' | 'values' | typeof Symbol.iterator) => {
    const original = (Map.prototype as any)[name] as () => Iterator<unknown>;
    (map as any)[name] = function* () {
      for (const item of { [Symbol.iterator]: () => original.call(map) }) {
        counter.visited += 1;
        yield item;
      }
    };
  };
  wrap('entries');
  wrap('keys');
  wrap('values');
  wrap(Symbol.iterator);
  return counter;
}

afterEach(() => {
  vi.useRealTimers();
});

describe('rateLimitKey', () => {
  it('keeps IPv4 addresses as-is', () => {
    expect(rateLimitKey('203.0.113.7')).toBe('203.0.113.7');
  });

  it('groups IPv6 clients by /64 prefix', () => {
    expect(rateLimitKey('2001:db8:1:2::1')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('2001:db8:1:2:ffff:eeee:dddd:cccc')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('2001:DB8:0001:0002:0:0:0:9')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('2001:db8:1:3::1')).toBe('2001:db8:1:3::/64');
    expect(rateLimitKey('::1')).toBe('0:0:0:0::/64');
    expect(rateLimitKey('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
  });

  it('collapses IPv4-mapped IPv6 to plain IPv4', () => {
    expect(rateLimitKey('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(rateLimitKey('::ffff:7f00:1')).toBe('127.0.0.1');
  });

  it('falls back to a fixed key when the address is missing', () => {
    expect(rateLimitKey(undefined)).toBe('unknown');
    expect(rateLimitKey('')).toBe('unknown');
  });
});

describe('RateWindowStore', () => {
  it('never exceeds the cap and does constant work per hit under a 20k-address flood', () => {
    const store = new RateWindowStore();
    const counter = countIteration(store);
    const now = 1_000_000;
    const hits = 20_000;
    let maxSize = 0;
    for (let i = 0; i < hits; i++) {
      store.hit(distinctIPv4(i), now);
      maxSize = Math.max(maxSize, store.size);
    }
    expect(maxSize).toBe(MAX_TRACKED_IPS);
    expect(store.size).toBe(MAX_TRACKED_IPS);
    expect(counter.visited).toBe(0);
    const pending = (store as any).queue.length - (store as any).head;
    expect(pending).toBeLessThanOrEqual(MAX_TRACKED_IPS);
  });

  it('evicts the oldest window first when full', () => {
    const store = new RateWindowStore(3);
    store.hit('a', 0);
    store.hit('b', 1);
    store.hit('c', 2);
    store.hit('d', 3);
    expect(store.size).toBe(3);
    expect(store.hit('b', 4).count).toBe(2);
    expect(store.hit('a', 5).count).toBe(1);
  });

  it('prunes expired windows from the front and restarts the count', () => {
    const store = new RateWindowStore();
    store.hit('a', 0);
    store.hit('a', 0);
    store.hit('b', 30_000);
    expect(store.hit('a', 59_999).count).toBe(3);
    expect(store.hit('a', 60_000).count).toBe(1);
    expect(store.size).toBe(2);
    store.hit('c', 90_000);
    expect(store.size).toBe(2); // 'b' expired at 90_000
  });
});

describe('rate limiter middleware under a distinct-address flood', () => {
  for (const [name, make] of [
    ['proxy', () => createProxyRateLimiter(120)],
    ['admin', () => createAdminRateLimiter(600)],
  ] as const) {
    it(`${name}: still limits a known client after 20k distinct addresses`, () => {
      vi.useFakeTimers();
      vi.setSystemTime(1_000_000);
      const limiter = make();
      const next: NextFunction = vi.fn();
      const limit = name === 'proxy' ? 120 : 600;

      for (let i = 0; i < 20_000; i++) limiter(fakeReq(distinctIPv4(i)), fakeRes(), next);
      expect(next).toHaveBeenCalledTimes(20_000);

      let last = fakeRes();
      for (let i = 0; i <= limit; i++) {
        last = fakeRes();
        limiter(fakeReq('198.51.100.1'), last, next);
      }
      expect(last.statusCode).toBe(429);
      expect(last.headers['x-ratelimit-limit']).toBe(String(limit));
    });

    it(`${name}: shares one budget across an IPv6 /64`, () => {
      const limiter = make();
      const next: NextFunction = vi.fn();
      const limit = name === 'proxy' ? 120 : 600;
      let last = fakeRes();
      for (let i = 0; i <= limit; i++) {
        last = fakeRes();
        limiter(fakeReq(`2001:db8:aa:bb::${(i + 1).toString(16)}`), last, next);
      }
      expect(last.statusCode).toBe(429);
      const other = fakeRes();
      limiter(fakeReq('2001:db8:aa:bc::1'), other, next);
      expect(other.statusCode).toBe(200);
    });
  }
});
