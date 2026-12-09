import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import http from 'node:http';
import express, { type Express } from 'express';
import { authRouter } from '../../routes/auth.js';
import { initDb, getDb } from '../../db/index.js';
import { generateSetupCode, getSetupCode } from '../../lib/setup-code.js';

// FIX 1: first-run setup is frictionless from the local machine (loopback) but
// a remote caller must present the one-time setup code minted at boot. The real
// connection here is always loopback, so a middleware overrides req.socket with
// the address under test (the route reads req.socket.remoteAddress, never req.ip
// or X-Forwarded-For).

function appWithRemote(remoteAddr: string): Express {
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    Object.defineProperty(req, 'socket', { value: { remoteAddress: remoteAddr }, configurable: true });
    next();
  });
  app.use('/api/auth', authRouter);
  return app;
}

async function postSetup(app: Express, body: unknown, headers: Record<string, string> = {}) {
  const server = app.listen(0, '127.0.0.1');
  if (!server.listening) await new Promise<void>(resolve => server.once('listening', () => resolve()));
  const addr = server.address() as { port: number };
  const res = await fetch(`http://127.0.0.1:${addr.port}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  server.close();
  return { status: res.status, body: data };
}

// node:http rather than fetch: the Host header is under test, and fetch does
// not let a caller set it.
async function postSetupRaw(app: Express, body: unknown, headers: Record<string, string>) {
  const server = app.listen(0, '127.0.0.1');
  if (!server.listening) await new Promise<void>(resolve => server.once('listening', () => resolve()));
  const { port } = server.address() as { port: number };
  try {
    return await new Promise<{ status: number; body: any }>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, method: 'POST', path: '/api/auth/setup', headers: { 'Content-Type': 'application/json', ...headers } }, res => {
        let data = '';
        res.on('data', c => { data += c; });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data ? JSON.parse(data) : null }));
      });
      req.on('error', reject);
      req.end(JSON.stringify(body));
    });
  } finally {
    server.close();
  }
}

const CREDS = { email: 'admin@example.com', password: 'supersecret' };

describe('First-run setup code gate (FIX 1)', () => {
  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    initDb(':memory:');
  });

  beforeEach(() => {
    // Reset to an unclaimed dashboard and mint a fresh code for each case.
    const db = getDb();
    db.prepare('DELETE FROM sessions').run();
    db.prepare('DELETE FROM users').run();
    generateSetupCode();
  });

  it('allows setup from IPv4 loopback without a code', async () => {
    const { status, body } = await postSetup(appWithRemote('127.0.0.1'), CREDS);
    expect(status).toBe(201);
    expect(typeof body.token).toBe('string');
  });

  it('allows setup from IPv6 loopback without a code', async () => {
    const { status } = await postSetup(appWithRemote('::1'), CREDS);
    expect(status).toBe(201);
  });

  it('allows setup from an IPv4-mapped IPv6 loopback without a code', async () => {
    const { status } = await postSetup(appWithRemote('::ffff:127.0.0.1'), CREDS);
    expect(status).toBe(201);
  });

  it('rejects remote setup with no code (403 setup_code_required)', async () => {
    const { status, body } = await postSetup(appWithRemote('203.0.113.7'), CREDS);
    expect(status).toBe(403);
    expect(body.error.type).toBe('setup_code_required');
    // No account was created.
    const count = (getDb().prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    expect(count).toBe(0);
  });

  it('rejects remote setup with a wrong code', async () => {
    const { status, body } = await postSetup(appWithRemote('203.0.113.7'), { ...CREDS, setupCode: 'WRONGCODE9' });
    expect(status).toBe(403);
    expect(body.error.type).toBe('setup_code_required');
  });

  it('allows remote setup with the correct code', async () => {
    const code = getSetupCode();
    expect(code).toBeTruthy();
    const { status, body } = await postSetup(appWithRemote('203.0.113.7'), { ...CREDS, setupCode: code });
    expect(status).toBe(201);
    expect(typeof body.token).toBe('string');
  });

  // The documented reverse-proxy deployment (Caddy/nginx/Traefik on the same
  // host, docs/en/proxy/OVERVIEW.md) makes every request a loopback socket, so
  // the socket test alone said "local" for the entire internet and any visitor
  // could claim an unclaimed dashboard with no code. A forwarded hop can never
  // GRANT locality, but a non-loopback one withdraws it.
  it('rejects a loopback socket whose forwarded hop is remote', async () => {
    const { status, body } = await postSetup(
      appWithRemote('127.0.0.1'),
      CREDS,
      { 'X-Forwarded-For': '203.0.113.7' },
    );
    expect(status).toBe(403);
    expect(body.error.type).toBe('setup_code_required');
    const count = (getDb().prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    expect(count).toBe(0);
  });

  it('still allows a same-host proxy that forwards a local browser', async () => {
    const { status } = await postSetup(
      appWithRemote('127.0.0.1'),
      CREDS,
      { 'X-Forwarded-For': '127.0.0.1' },
    );
    expect(status).toBe(201);
  });

  it('accepts the setup code through a proxy with a remote forwarded hop', async () => {
    const code = getSetupCode();
    expect(code).toBeTruthy();
    const { status } = await postSetup(
      appWithRemote('127.0.0.1'),
      { ...CREDS, setupCode: code },
      { 'X-Forwarded-For': '203.0.113.7' },
    );
    expect(status).toBe(201);
  });

  it('still 409s a second setup once an account exists (remote, even with a code)', async () => {
    // Claim locally first.
    expect((await postSetup(appWithRemote('127.0.0.1'), CREDS)).status).toBe(201);
    const { status, body } = await postSetup(appWithRemote('203.0.113.7'), { email: 'second@example.com', password: 'supersecret', setupCode: getSetupCode() ?? 'x' });
    expect(status).toBe(409);
    expect(body.error.type).toBe('setup_complete');
  });

  // DNS rebinding: the loopback exemption must not apply to a page whose Host
  // names another site, even with ALLOWED_HOSTS unset.
  it('requires the code for a loopback request with a rebinding Host header', async () => {
    const evil = await postSetupRaw(appWithRemote('127.0.0.1'), CREDS, { host: 'evil.example:3001' });
    expect(evil.status).toBe(403);
    expect(evil.body.error.type).toBe('setup_code_required');
    const count = (getDb().prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    expect(count).toBe(0);

    const local = await postSetupRaw(appWithRemote('127.0.0.1'), CREDS, { host: 'localhost:3001' });
    expect(local.status).toBe(201);
  });

  it('requires the code for a cross-site page on localhost', async () => {
    const res = await postSetupRaw(appWithRemote('127.0.0.1'), CREDS, { host: 'localhost:3001', 'sec-fetch-site': 'cross-site' });
    expect(res.status).toBe(403);
  });

  // TRUST_PROXY=1 says a proxy sits in front: a loopback socket with no
  // forwarded hop is that proxy dropping the header, not a local browser.
  it('requires the code behind TRUST_PROXY when X-Forwarded-For is missing', async () => {
    const app = appWithRemote('127.0.0.1');
    app.set('trust proxy', 1);
    expect((await postSetupRaw(app, CREDS, { host: 'localhost:3001' })).status).toBe(403);
    expect((await postSetupRaw(app, CREDS, { host: 'localhost:3001', 'x-forwarded-for': '127.0.0.1' })).status).toBe(201);
  });
});
