import { describe, it, expect } from 'vitest';
import { createLoginThrottle } from '../../lib/login-throttle.js';

const LOCKOUT_MS = 15 * 60 * 1000;
const make = (maxTracked = 10_000) =>
  createLoginThrottle({ maxAttempts: 5, lockoutMs: LOCKOUT_MS, maxTracked });

describe('login throttle eviction', () => {
  // Filling the map used to delete every unlocked bucket, so four guesses
  // plus a junk-address flood reset the target's count.
  it('keeps a partial failure count when the map is flooded with junk addresses', () => {
    const t = make();
    const now = 1_000_000;
    for (let i = 0; i < 4; i++) t.recordFailure('owner@example.com', now);
    for (let i = 0; i < 10_001; i++) t.recordFailure(`junk-${i}@example.com`, now);
    expect(t.isLockedOut('owner@example.com', now)).toBe(false);
    t.recordFailure('owner@example.com', now);
    expect(t.isLockedOut('owner@example.com', now)).toBe(true);
    expect(t.retryAfterSec('owner@example.com', now)).toBe(LOCKOUT_MS / 1000);
  });

  it('keeps an active lockout through a flood', () => {
    const t = make();
    const now = 1_000_000;
    for (let i = 0; i < 5; i++) t.recordFailure('owner@example.com', now);
    for (let i = 0; i < 20_000; i++) t.recordFailure(`junk-${i}@example.com`, now + 1);
    expect(t.isLockedOut('owner@example.com', now + 1)).toBe(true);
  });

  it('stays bounded and caps untracked addresses through a shared bucket once full', () => {
    const t = make(100);
    const now = 1_000_000;
    for (let i = 0; i < 100; i++) t.recordFailure(`junk-${i}@example.com`, now);
    expect(t.size()).toBe(100);
    // A fresh address cannot get its own five tries while the map is full.
    for (let i = 0; i < 5; i++) t.recordFailure(`spray-${i}@example.com`, now);
    expect(t.size()).toBe(100);
    expect(t.isLockedOut('owner@example.com', now)).toBe(true);
    // Tracked buckets keep their own state.
    expect(t.isLockedOut('junk-0@example.com', now)).toBe(false);
  });

  it('prunes only buckets idle for the whole lockout window', () => {
    const t = make(100);
    const start = 1_000_000;
    for (let i = 0; i < 4; i++) t.recordFailure('owner@example.com', start);
    for (let i = 0; i < 99; i++) t.recordFailure(`junk-${i}@example.com`, start + LOCKOUT_MS - 1);
    // Not yet stale: owner still holds its four failures.
    t.recordFailure('owner@example.com', start + LOCKOUT_MS - 1);
    expect(t.isLockedOut('owner@example.com', start + LOCKOUT_MS - 1)).toBe(true);

    const later = start + 3 * LOCKOUT_MS;
    expect(t.isLockedOut('owner@example.com', later)).toBe(false);
    expect(t.size()).toBe(0);
    t.recordFailure('new@example.com', later);
    expect(t.size()).toBe(1);
  });

  it('starts a fresh count after a full idle window', () => {
    const t = make();
    for (let i = 0; i < 4; i++) t.recordFailure('owner@example.com', 0);
    t.recordFailure('owner@example.com', LOCKOUT_MS);
    expect(t.isLockedOut('owner@example.com', LOCKOUT_MS)).toBe(false);
  });

  it('clears a bucket on successful sign-in', () => {
    const t = make();
    for (let i = 0; i < 4; i++) t.recordFailure('owner@example.com', 0);
    t.clear('owner@example.com');
    t.recordFailure('owner@example.com', 0);
    expect(t.isLockedOut('owner@example.com', 0)).toBe(false);
  });
});
