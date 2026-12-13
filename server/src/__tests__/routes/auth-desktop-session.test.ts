import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import http from 'node:http';
import express, { type Express } from 'express';
import { authRouter } from '../../routes/auth.js';
import { initDb, getDb } from '../../db/index.js';
import { validateSession, userCount, issueDesktopSignInNonce, consumeDesktopSignInNonce, isDesktopTrustedSession, resetDesktopAuthState } from '../../services/auth.js';

// #1399: the desktop app's dashboard opened in a normal browser tab must sign
// in without a form. POST /api/auth/desktop-session mints the install's session,
// but only for the desktop embedder, over loopback, with a localhost Host
// header, and never for another site's page. The real connection here is
// always loopback, so a middleware overrides req.socket for the remote cases.

function app(remoteAddr = '127.0.0.1'): Express {
  const a = express();
  a.use(express.json());
  a.use((req, _res, next) => {
    Object.defineProperty(req, 'socket', { value: { remoteAddress: remoteAddr }, configurable: true });
    next();
  });
  a.use('/api/auth', authRouter);
  return a;
}

// node:http rather than fetch: the Host header is the thing under test, and
// fetch does not let a caller set it.
async function call(a: Express, method: 'GET' | 'POST', path: string, headers: Record<string, string> = {}, body?: unknown) {
  const server = a.listen(0, '127.0.0.1');
  if (!server.listening) await new Promise<void>(resolve => server.once('listening', () => resolve()));
  const { port } = server.address() as { port: number };
  try {
    return await new Promise<{ status: number; body: any }>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, method, path, headers: { host: `127.0.0.1:${port}`, ...headers } }, res => {
        let data = '';
        res.on('data', c => { data += c; });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data ? JSON.parse(data) : null }));
      });
      req.on('error', reject);
      if (body !== undefined) {
        req.setHeader('content-type', 'application/json');
        req.end(JSON.stringify(body));
      } else {
        req.end();
      }
    });
  } finally {
    server.close();
  }
}

// The tray's "Open in Browser" nonce, which the shell issues in-process.
const withNonce = () => ({ nonce: issueDesktopSignInNonce() });

describe('POST /api/auth/desktop-session (#1399)', () => {
  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    initDb(':memory:');
  });

  beforeEach(() => {
    getDb().prepare('DELETE FROM sessions').run();
    getDb().prepare('DELETE FROM users').run();
    resetDesktopAuthState();
    process.env.FREEAPI_DESKTOP = '1';
  });

  afterAll(() => {
    delete process.env.FREEAPI_DESKTOP;
  });

  it('mints a working session for a local browser tab and creates the hidden account on first run', async () => {
    expect(userCount()).toBe(0);
    const status = await call(app(), 'GET', '/api/auth/status');
    expect(status.body).toMatchObject({ authenticated: false, desktop: true });

    const res = await call(app(), 'POST', '/api/auth/desktop-session', { 'sec-fetch-site': 'same-origin', origin: 'http://127.0.0.1:31415' }, withNonce());
    expect(res.status).toBe(200);
    expect(validateSession(res.body.token)?.email).toBe('desktop@localhost');
    expect(userCount()).toBe(1);
  });

  it('accepts localhost and [::1] host names', async () => {
    for (const host of ['localhost:31415', '[::1]:31415']) {
      const res = await call(app(), 'POST', '/api/auth/desktop-session', { host }, withNonce());
      expect(res.status, host).toBe(200);
    }
  });

  it('refuses web and Docker installs (no FREEAPI_DESKTOP)', async () => {
    delete process.env.FREEAPI_DESKTOP;
    expect((await call(app(), 'GET', '/api/auth/status')).body.desktop).toBe(false);
    expect((await call(app(), 'POST', '/api/auth/desktop-session', {}, withNonce())).status).toBe(403);
  });

  it('refuses a LAN caller when the app binds 0.0.0.0', async () => {
    expect((await call(app('192.168.1.20'), 'POST', '/api/auth/desktop-session', {}, withNonce())).status).toBe(403);
    expect((await call(app('192.168.1.20'), 'GET', '/api/auth/status')).body.desktop).toBe(false);
  });

  it('refuses a request relayed by a local reverse proxy from a remote client', async () => {
    const res = await call(app(), 'POST', '/api/auth/desktop-session', { 'x-forwarded-for': '203.0.113.9' }, withNonce());
    expect(res.status).toBe(403);
  });

  // #1884: an appending local proxy leaves the caller's own header in front of the
  // hop it adds, so the front of the list must never be the deciding value.
  it('refuses a proxied request that claims a loopback client in front of the proxy hop', async () => {
    const res = await call(app(), 'POST', '/api/auth/desktop-session', {
      'x-forwarded-for': '127.0.0.1, 203.0.113.9',
    }, withNonce());
    expect(res.status).toBe(403);
    // The refused request must not have created the install's account either.
    expect(userCount()).toBe(0);
  });

  it('refuses a DNS-rebinding page (non-local Host header)', async () => {
    const res = await call(app(), 'POST', '/api/auth/desktop-session', { host: 'evil.example:31415' }, withNonce());
    expect(res.status).toBe(403);
  });

  it('refuses another site firing a request at localhost', async () => {
    expect((await call(app(), 'POST', '/api/auth/desktop-session', { 'sec-fetch-site': 'cross-site' }, withNonce())).status).toBe(403);
    expect((await call(app(), 'POST', '/api/auth/desktop-session', { origin: 'https://evil.example' }, withNonce())).status).toBe(403);
    expect(userCount()).toBe(0);
  });

  // Loopback is not a credential: another OS user or any local process can
  // open a socket to 127.0.0.1 and send a localhost Host with no Origin. Without
  // the shell-issued nonce it must get nothing.
  describe('one-time nonce', () => {
    it('refuses a plain local client (curl) with no nonce, and creates no account', async () => {
      const res = await call(app(), 'POST', '/api/auth/desktop-session');
      expect(res.status).toBe(403);
      expect(res.body.error.type).toBe('desktop_signin_forbidden');
      expect(userCount()).toBe(0);
    });

    it('refuses a guessed or malformed nonce', async () => {
      issueDesktopSignInNonce();
      for (const nonce of ['a'.repeat(64), 'not-hex', '', 42, null]) {
        const res = await call(app(), 'POST', '/api/auth/desktop-session', {}, { nonce });
        expect(res.status, String(nonce)).toBe(403);
      }
      expect(userCount()).toBe(0);
    });

    it('accepts a nonce exactly once', async () => {
      const body = withNonce();
      const first = await call(app(), 'POST', '/api/auth/desktop-session', {}, body);
      expect(first.status).toBe(200);
      expect(isDesktopTrustedSession(first.body.token)).toBe(true);
      const replay = await call(app(), 'POST', '/api/auth/desktop-session', {}, body);
      expect(replay.status).toBe(403);
    });

    it('does not burn a valid nonce on a refused remote request', async () => {
      const body = withNonce();
      expect((await call(app('192.168.1.20'), 'POST', '/api/auth/desktop-session', {}, body)).status).toBe(403);
      expect((await call(app(), 'POST', '/api/auth/desktop-session', {}, body)).status).toBe(200);
    });

    it('expires a nonce after two minutes', () => {
      const t0 = 1_000_000;
      const nonce = issueDesktopSignInNonce(t0);
      expect(consumeDesktopSignInNonce(nonce, t0 + 2 * 60 * 1000 + 1)).toBe(false);
      const fresh = issueDesktopSignInNonce(t0);
      expect(consumeDesktopSignInNonce(fresh, t0 + 60 * 1000)).toBe(true);
    });

    it('caps outstanding nonces so a flood cannot grow memory', () => {
      const first = issueDesktopSignInNonce();
      for (let i = 0; i < 64; i++) issueDesktopSignInNonce();
      expect(consumeDesktopSignInNonce(first)).toBe(false);
    });
  });
});
