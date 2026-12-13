// Per-email login lockout (routes/auth.ts). Bounded so a flood of distinct
// addresses cannot grow it without limit, but the bound must never cost a
// real account its failure count: wiping every unlocked bucket when the map
// filled let an attacker make four guesses, spray 10k junk addresses, and get
// a fresh five-try budget for the target.
//
// So a bucket is only ever dropped once it is stale — no failure and no lock
// within the lockout window. Every failure re-inserts its bucket, so Map
// insertion order is last-failure order and stale buckets sit at the front.
// When the map is full of live buckets, failures for untracked addresses
// share one overflow bucket, and untracked addresses are locked whenever it
// is. That is a global cap on untracked failures; it can lock out an
// untracked account, which an attacker who knows the address could already
// do with five guesses.

interface Bucket {
  count: number;
  lockedUntil: number;
  lastFailureAt: number;
}

export interface LoginThrottleOptions {
  maxAttempts: number;
  lockoutMs: number;
  maxTracked: number;
}

export interface LoginThrottle {
  isLockedOut(key: string, now?: number): boolean;
  retryAfterSec(key: string, now?: number): number;
  recordFailure(key: string, now?: number): void;
  clear(key: string): void;
  size(): number;
}

export function createLoginThrottle(opts: LoginThrottleOptions): LoginThrottle {
  const { maxAttempts, lockoutMs, maxTracked } = opts;
  const buckets = new Map<string, Bucket>();
  const overflow: Bucket = { count: 0, lockedUntil: 0, lastFailureAt: 0 };

  const isStale = (b: Bucket, now: number) =>
    b.lockedUntil <= now && now - b.lastFailureAt >= lockoutMs;

  function pruneStale(now: number): void {
    for (const [key, b] of buckets) {
      if (!isStale(b, now)) break;
      buckets.delete(key);
    }
  }

  function lookup(key: string, now: number): Bucket | undefined {
    pruneStale(now);
    const b = buckets.get(key);
    if (b) return b;
    return buckets.size >= maxTracked ? overflow : undefined;
  }

  function bump(b: Bucket, now: number): void {
    if (isStale(b, now)) b.count = 0;
    b.count++;
    b.lastFailureAt = now;
    if (b.count >= maxAttempts) {
      b.lockedUntil = now + lockoutMs;
      b.count = 0;
    }
  }

  return {
    isLockedOut(key, now = Date.now()) {
      const b = lookup(key, now);
      return !!b && b.lockedUntil > now;
    },
    retryAfterSec(key, now = Date.now()) {
      const b = lookup(key, now);
      if (!b || b.lockedUntil <= now) return 0;
      return Math.max(1, Math.ceil((b.lockedUntil - now) / 1000));
    },
    recordFailure(key, now = Date.now()) {
      pruneStale(now);
      let b = buckets.get(key);
      if (b) {
        buckets.delete(key);
      } else if (buckets.size >= maxTracked) {
        bump(overflow, now);
        return;
      } else {
        b = { count: 0, lockedUntil: 0, lastFailureAt: 0 };
      }
      bump(b, now);
      buckets.set(key, b);
    },
    clear(key) {
      buckets.delete(key);
    },
    size() {
      return buckets.size;
    },
  };
}
