import { describe, it, expect } from 'vitest';
import express from 'express';
import { isLoopbackAddress, forwardedPeerAddress, isLoopbackRequest, isTrustedLocalRequest } from '../../lib/loopback.js';

// Locality (#1884): the socket peer decides, and the RIGHT-most forwarded hop
// (the one the nearest proxy appended) can withdraw it, never grant it.
const req = (remoteAddress: string, forwarded?: string) => ({
  socket: { remoteAddress },
  headers: forwarded === undefined ? {} : { 'x-forwarded-for': forwarded },
});

describe('isLoopbackAddress', () => {
  it.each(['127.0.0.1', '127.1.2.3', '127.255.255.255', '::1', '::ffff:127.0.0.1', ' 127.0.0.1 '])('accepts %s', a => {
    expect(isLoopbackAddress(a)).toBe(true);
  });
  it.each(['127.999.0.1', '127.0.0.256', '127.0.0', '128.0.0.1', '10.0.0.1', '::2', '', '127.0.0.1:8080', 'localhost'])('rejects %s', a => {
    expect(isLoopbackAddress(a)).toBe(false);
  });
});

describe('forwardedPeerAddress', () => {
  it('returns the right-most non-empty hop', () => {
    expect(forwardedPeerAddress('127.0.0.1, 203.0.113.9')).toBe('203.0.113.9');
    expect(forwardedPeerAddress(', 203.0.113.9')).toBe('203.0.113.9');
    expect(forwardedPeerAddress(['127.0.0.1', '198.51.100.7'])).toBe('198.51.100.7');
    expect(forwardedPeerAddress(undefined)).toBe('');
    expect(forwardedPeerAddress(' , ')).toBe('');
  });
});

describe('isLoopbackRequest', () => {
  it('is local for a loopback socket with no forwarded hop', () => {
    expect(isLoopbackRequest(req('127.0.0.1'))).toBe(true);
    expect(isLoopbackRequest(req('::ffff:127.0.0.1'))).toBe(true);
  });
  it('is local when the proxy itself saw a loopback client', () => {
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1'))).toBe(true);
    expect(isLoopbackRequest(req('127.0.0.1', '203.0.113.9, 127.0.0.1'))).toBe(true);
  });
  it('is not local when a caller prepends 127.0.0.1 through an appending proxy', () => {
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1, 203.0.113.9'))).toBe(false);
  });
  it('is not local for an empty first hop', () => {
    expect(isLoopbackRequest(req('127.0.0.1', ',203.0.113.9'))).toBe(false);
  });
  it('never grants locality to a remote socket', () => {
    expect(isLoopbackRequest(req('192.168.1.42', '127.0.0.1'))).toBe(false);
  });
});

// TRUST_PROXY says a proxy sits in front, so a loopback socket proves nothing:
// the forwarded hop at the configured depth must exist and be loopback.
describe('isLoopbackRequest with TRUST_PROXY', () => {
  it('fails closed when the proxy omits X-Forwarded-For (TRUST_PROXY=1)', () => {
    expect(isLoopbackRequest(req('127.0.0.1'), 1)).toBe(false);
    expect(isLoopbackRequest(req('127.0.0.1', '  '), 1)).toBe(false);
  });
  it('reads the hop at the configured depth, not the last entry (TRUST_PROXY=2)', () => {
    expect(isLoopbackRequest(req('127.0.0.1', '203.0.113.5, 127.0.0.1'), 2)).toBe(false);
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1, 127.0.0.1'), 2)).toBe(true);
    // Fewer hops than the configured proxies: no client can be named.
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1'), 2)).toBe(false);
  });
  it('trusts the proxy-observed loopback client (TRUST_PROXY=1)', () => {
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1'), 1)).toBe(true);
    expect(isLoopbackRequest(req('127.0.0.1', '203.0.113.5'), 1)).toBe(false);
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1, 203.0.113.5'), 1)).toBe(false);
    expect(isLoopbackRequest(req('127.0.0.1', '203.0.113.5,,127.0.0.1'), 1)).toBe(false);
  });
  it('with TRUST_PROXY=true, needs every hop to be loopback', () => {
    expect(isLoopbackRequest(req('127.0.0.1'), true)).toBe(false);
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1, ::1'), true)).toBe(true);
    expect(isLoopbackRequest(req('127.0.0.1', '127.0.0.1, 203.0.113.5'), true)).toBe(false);
  });
  it('uses the app trust setting, including an address list', () => {
    const app = express();
    app.set('trust proxy', ['127.0.0.1', '10.0.0.0/8']);
    const withApp = (remoteAddress: string, forwarded?: string) => ({ ...req(remoteAddress, forwarded), app });
    expect(isLoopbackRequest(withApp('127.0.0.1'))).toBe(false);
    expect(isLoopbackRequest(withApp('127.0.0.1', '203.0.113.5, 10.1.2.3'))).toBe(false);
    expect(isLoopbackRequest(withApp('127.0.0.1', '::1, 10.1.2.3'))).toBe(true);
    // Every address trusted: the real client is unknown.
    expect(isLoopbackRequest(withApp('127.0.0.1', '127.0.0.1'))).toBe(false);
  });
  it('fails closed when the loopback socket is not a listed proxy', () => {
    const app = express();
    app.set('trust proxy', ['10.0.0.0/8']);
    const withApp = (forwarded?: string) => ({ ...req('127.0.0.1', forwarded), app });
    expect(isLoopbackRequest(withApp('203.0.113.5'))).toBe(false);
    expect(isLoopbackRequest(withApp('127.0.0.1'))).toBe(false);
    expect(isLoopbackRequest(withApp())).toBe(false);
  });
  it('keeps a direct local request local when TRUST_PROXY is unset', () => {
    expect(isLoopbackRequest(req('127.0.0.1'), false)).toBe(true);
    expect(isLoopbackRequest({ ...req('127.0.0.1'), app: express() })).toBe(true);
  });
  it('never grants locality to a remote socket', () => {
    expect(isLoopbackRequest(req('203.0.113.5', '127.0.0.1'), 1)).toBe(false);
  });
});

// DNS rebinding: a rebinding page reaches the loopback socket but names its
// own host, and another site's page is named by Sec-Fetch-Site / Origin.
describe('isTrustedLocalRequest', () => {
  const browser = (host: string | undefined, extra: Record<string, string> = {}, app?: ReturnType<typeof express>) => ({
    socket: { remoteAddress: '127.0.0.1' },
    headers: { ...(host === undefined ? {} : { host }), ...extra },
    ...(app ? { app } : {}),
  });
  it('accepts loopback host names', () => {
    for (const host of ['localhost:3001', '127.0.0.1:3001', '[::1]:3001', 'LOCALHOST']) {
      expect(isTrustedLocalRequest(browser(host)), host).toBe(true);
    }
    expect(isTrustedLocalRequest(browser('localhost:3001', { 'sec-fetch-site': 'same-origin', origin: 'http://localhost:3001' }))).toBe(true);
  });
  it('refuses a rebinding host, a missing host and a cross-site page', () => {
    expect(isTrustedLocalRequest(browser('evil.example:3001'))).toBe(false);
    expect(isTrustedLocalRequest(browser(undefined))).toBe(false);
    expect(isTrustedLocalRequest(browser('localhost:3001', { 'sec-fetch-site': 'cross-site' }))).toBe(false);
    expect(isTrustedLocalRequest(browser('localhost:3001', { origin: 'http://evil.example:3001' }))).toBe(false);
  });
  it('accepts ALLOWED_HOSTS names, but not the * wildcard', () => {
    const app = express();
    app.set('allowed hosts', ['freellmapi.home.arpa']);
    expect(isTrustedLocalRequest(browser('freellmapi.home.arpa:3001', {}, app))).toBe(true);
    expect(isTrustedLocalRequest(browser('evil.example:3001', {}, app))).toBe(false);
    const wildcard = express();
    wildcard.set('allowed hosts', ['*']);
    expect(isTrustedLocalRequest(browser('evil.example:3001', {}, wildcard))).toBe(false);
  });
  it('still needs a loopback socket', () => {
    expect(isTrustedLocalRequest({ socket: { remoteAddress: '192.168.1.20' }, headers: { host: 'localhost' } })).toBe(false);
  });
});
