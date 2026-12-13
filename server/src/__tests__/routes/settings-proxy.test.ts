import { describe, it, expect, vi, beforeAll, beforeEach, afterAll, afterEach } from 'vitest';
import type { Express } from 'express';
import { createApp } from '../../app.js';
import { getSetting, initDb } from '../../db/index.js';
import { mintDashboardToken } from '../helpers/auth.js';
import { applyFetchRelayToken, applyProxyMode, applyProxyUrl, getFetchRelayToken, getProxyMode, getProxyUrl, FETCH_RELAY_AUTH_HEADER } from '../../lib/proxy.js';
import { resetReauthFailures } from '../../services/auth.js';

// #838 falls back to the OS-wide proxy (scutil/reg/gsettings) when nothing is
// configured in the DB or the env, so on a machine whose system proxy is set
// the "clears the proxy on an empty string" case would read the ambient proxy
// back. '' parses as "no proxy" in every platform branch.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  execFileSync: () => '',
}));

// The owner re-enters the dashboard password (mintDashboardToken's) by default,
// because changing where the proxy points requires it. Pass `null` to send a
// bare session, the way a stolen token would arrive.
async function request(app: Express, method: string, path: string, body: any, token: string, password: string | null = 'password123') {
  const server = app.listen(0, '127.0.0.1');
  if (!server.listening) await new Promise<void>(resolve => server.once('listening', () => resolve()));
  const addr = server.address() as any;
  const headers: Record<string, string> = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };
  if (password !== null) headers['x-reauth-password'] = password;
  const res = await fetch(`http://127.0.0.1:${addr.port}${path}`, {
    method,
    headers,
    body: JSON.stringify(body),
  });
  const raw = await res.text();
  server.close();
  let json: any = null;
  try { json = JSON.parse(raw); } catch {}
  return { status: res.status, body: json };
}

// PUT /api/settings/proxy is the only place a proxy URL is validated, so the
// scheme allow-list here is what actually decides whether a user can save
// `socks5h://` from the dashboard (#630).
describe('PUT /api/settings/proxy scheme validation', () => {
  let app: Express;
  let token: string;

  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    for (const name of ['PROXY_MODE', 'PROXY_URL', 'FETCH_RELAY_TOKEN', 'ALL_PROXY', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY']) {
      delete process.env[name];
      delete process.env[name.toLowerCase()];
    }
    initDb(':memory:');
    app = createApp();
    token = mintDashboardToken();
  });

  afterAll(() => {
    applyProxyMode('forward');
    applyProxyUrl('');
    applyFetchRelayToken('');
  });

  const accepted = [
    'http://proxy.corp.com:8080',
    'https://proxy.corp.com:8443',
    'socks5://127.0.0.1:1080',
    'socks5h://127.0.0.1:1080',
    'socks4://127.0.0.1:1080',
    'socks4a://127.0.0.1:1080',
  ];

  for (const proxyUrl of accepted) {
    it(`accepts ${proxyUrl}`, async () => {
      const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl }, token);
      expect(status).toBe(200);
      expect(body.proxyUrl).toBe(proxyUrl);
    });
  }

  it('accepts socks5h with credentials', async () => {
    const proxyUrl = 'socks5h://user:pass@127.0.0.1:1080';
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl }, token);
    expect(status).toBe(200);
    expect(body.proxyUrl).toBe(proxyUrl);
  });

  it('rejects an unsupported scheme', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: 'ftp://proxy:21' }, token);
    expect(status).toBe(400);
    expect(body.error.message).toMatch(/socks5h/);
  });

  it('rejects a malformed URL', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: 'not a url' }, token);
    expect(status).toBe(400);
    expect(body.error.type).toBe('invalid_request_error');
  });

  it('clears the proxy on an empty string', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: '', proxyMode: 'forward' }, token);
    expect(status).toBe(200);
    expect(body.proxyUrl).toBe('');
  });

  it('saves fetch-relay mode with an HTTPS endpoint', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'https://relay.example.workers.dev/secret',
    }, token);
    expect(status).toBe(200);
    expect(body.proxyMode).toBe('fetch-relay');
    expect(body.proxyUrl).toBe('https://relay.example.workers.dev/secret');
  });

  it('stores a Relay token without returning it from the settings API', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'https://relay.example.workers.dev',
      fetchRelayToken: 'relay-test-secret',
    }, token);

    expect(status).toBe(200);
    expect(body.fetchRelayTokenConfigured).toBe(true);
    expect(body).not.toHaveProperty('fetchRelayToken');
    expect(getSetting('fetch_relay_token')).not.toContain('relay-test-secret');

    const after = await request(app, 'GET', '/api/settings/proxy', undefined, token);
    expect(after.body.fetchRelayTokenConfigured).toBe(true);
    expect(after.body).not.toHaveProperty('fetchRelayToken');
  });

  it('rejects a SOCKS URL in fetch-relay mode without changing either setting', async () => {
    const before = await request(app, 'GET', '/api/settings/proxy', undefined, token);
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'socks5://127.0.0.1:1080',
    }, token);
    const after = await request(app, 'GET', '/api/settings/proxy', undefined, token);

    expect(status).toBe(400);
    expect(body.error.message).toMatch(/must use https/);
    expect(after.body.proxyMode).toBe(before.body.proxyMode);
    expect(after.body.proxyUrl).toBe(before.body.proxyUrl);
  });

  // Unlike a forward proxy, which only tunnels the TLS session, a relay is
  // handed the provider API key and the relay token in cleartext. A plaintext
  // hop to a remote relay puts both on the wire, so only loopback may use it.
  it('rejects a plaintext http relay on a remote host', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'http://relay.example.workers.dev',
    }, token);
    expect(status).toBe(400);
    expect(body.error.message).toMatch(/must use https/);
  });

  for (const proxyUrl of ['http://localhost:8787', 'http://127.0.0.1:8787', 'http://[::1]:8787']) {
    it(`accepts the loopback relay ${proxyUrl}`, async () => {
      const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
        proxyMode: 'fetch-relay',
        proxyUrl,
      }, token);
      expect(status).toBe(200);
      expect(body.proxyMode).toBe('fetch-relay');
      expect(body.proxyUrl).toBe(proxyUrl);
    });
  }

  it('rejects a malformed relay URL', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'relay.example.workers.dev',
    }, token);
    expect(status).toBe(400);
    expect(body.error.message).toMatch(/Invalid Fetch Relay URL/);
  });

  it('rejects an unknown proxy mode', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'transparent',
    }, token);
    expect(status).toBe(400);
    expect(body.error.message).toMatch(/forward or fetch-relay/);
  });

  // A body that decides neither the URL nor the mode must not be validated
  // against whatever getProxyUrl() currently reports — that may be an ambient
  // ALL_PROXY the dashboard never set and cannot correct, which would leave
  // the enabled switch and the bypass list permanently 400ing.
  it('does not validate the ambient proxy URL on an unrelated partial update', async () => {
    process.env.ALL_PROXY = 'not a url';
    applyProxyUrl('');
    try {
      const { status, body } = await request(app, 'PUT', '/api/settings/proxy', { enabled: false }, token);
      expect(status).toBe(200);
      expect(body.enabled).toBe(false);
    } finally {
      delete process.env.ALL_PROXY;
      applyProxyUrl('');
      await request(app, 'PUT', '/api/settings/proxy', { enabled: true }, token);
    }
  });
});

// The global proxy carries every provider request, and a fetch relay reads each
// one's provider API key in the clear. A stolen session must not be able to
// point it at a server it controls, nor make the Test button hand that server
// the saved relay token: both need the password, like key reveal and export.
describe('outbound proxy changes require the dashboard password', () => {
  let app: Express;
  let token: string;
  const SAVED_RELAY = 'https://relay.owner.example';
  const ATTACKER_RELAY = 'https://relay.attacker.example';
  const SAVED_TOKEN = 'saved-relay-secret';

  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    for (const name of ['PROXY_MODE', 'PROXY_URL', 'FETCH_RELAY_TOKEN', 'ALL_PROXY', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY']) {
      delete process.env[name];
      delete process.env[name.toLowerCase()];
    }
    process.env.PROXY_TEST_URL = 'https://provider.example/v1/models';
    initDb(':memory:');
    app = createApp();
    token = mintDashboardToken('owner@example.com');
  });

  beforeEach(async () => {
    resetReauthFailures();
    const saved = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'forward',
      proxyUrl: 'http://proxy.owner.example:8080',
      fetchRelayToken: '',
    }, token);
    expect(saved.status).toBe(200);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(() => {
    delete process.env.PROXY_TEST_URL;
    applyProxyMode('forward');
    applyProxyUrl('');
    applyFetchRelayToken('');
  });

  async function saveOwnerRelay() {
    const saved = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: SAVED_RELAY,
      fetchRelayToken: SAVED_TOKEN,
    }, token);
    expect(saved.status).toBe(200);
  }

  // Answers every probe sent to a relay and records the headers it carried;
  // the test's own calls to the app pass straight through.
  function captureRelayProbes() {
    const realFetch = globalThis.fetch;
    const probes: { url: string; auth: string | null }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: any, init?: any) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.startsWith('https://relay.')) {
        probes.push({ url, auth: new Headers(init?.headers).get(FETCH_RELAY_AUTH_HEADER) });
        return new Response('ok', { status: 200 });
      }
      return realFetch(input, init);
    });
    return probes;
  }

  it('refuses a session without the password that switches to a fetch relay', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: ATTACKER_RELAY,
    }, token, null);

    expect(status).toBe(403);
    expect(body.error.type).toBe('authentication_error');
    expect(getProxyMode()).toBe('forward');
    expect(getProxyUrl()).toBe('http://proxy.owner.example:8080');
    expect(getSetting('proxy_url')).toBe('http://proxy.owner.example:8080');
    expect(getSetting('proxy_mode')).toBe('forward');
  });

  it('refuses a new proxy URL alone without the password', async () => {
    const { status } = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: 'http://proxy.attacker.example:8080' }, token, null);
    expect(status).toBe(403);
    expect(getProxyUrl()).toBe('http://proxy.owner.example:8080');
  });

  it('refuses a mode switch alone without the password', async () => {
    await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: SAVED_RELAY }, token);
    const { status } = await request(app, 'PUT', '/api/settings/proxy', { proxyMode: 'fetch-relay' }, token, null);
    expect(status).toBe(403);
    expect(getProxyMode()).toBe('forward');
  });

  it('refuses a wrong password', async () => {
    const { status } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: ATTACKER_RELAY,
    }, token, 'not-the-password');
    expect(status).toBe(403);
    expect(getProxyMode()).toBe('forward');
  });

  it('lets the owner change the proxy with the password', async () => {
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: SAVED_RELAY,
    }, token);
    expect(status).toBe(200);
    expect(body.proxyMode).toBe('fetch-relay');
    expect(body.proxyUrl).toBe(SAVED_RELAY);
  });

  it('needs no password to re-save the current URL and mode, the enabled switch, or the bypass list', async () => {
    const resave = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'forward',
      proxyUrl: 'http://proxy.owner.example:8080',
    }, token, null);
    expect(resave.status).toBe(200);

    const toggled = await request(app, 'PUT', '/api/settings/proxy', { enabled: false }, token, null);
    expect(toggled.status).toBe(200);
    expect(toggled.body.enabled).toBe(false);

    const bypass = await request(app, 'PUT', '/api/settings/proxy', { enabled: true, bypassPlatforms: ['groq'] }, token, null);
    expect(bypass.status).toBe(200);
    expect(bypass.body.bypassPlatforms).toEqual(['groq']);
    await request(app, 'PUT', '/api/settings/proxy', { bypassPlatforms: [] }, token, null);
  });

  it('needs no password for a token-only change on the saved relay', async () => {
    await saveOwnerRelay();
    const { status, body } = await request(app, 'PUT', '/api/settings/proxy', {
      proxyMode: 'fetch-relay',
      proxyUrl: SAVED_RELAY,
      fetchRelayToken: 'rotated-secret',
    }, token, null);
    expect(status).toBe(200);
    expect(body.fetchRelayTokenConfigured).toBe(true);
    expect(getFetchRelayToken()).toBe('rotated-secret');
  });

  it('does not send the saved relay token to a different draft URL without the password', async () => {
    await saveOwnerRelay();
    const probes = captureRelayProbes();

    const { status, body } = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: ATTACKER_RELAY,
    }, token, null);

    expect(status).toBe(403);
    expect(body.error.type).toBe('authentication_error');
    expect(probes).toEqual([]);
  });

  it('sends only the caller-supplied token to a different draft URL', async () => {
    await saveOwnerRelay();
    const probes = captureRelayProbes();

    const { status } = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: ATTACKER_RELAY,
      fetchRelayToken: 'typed-token',
    }, token, null);

    expect(status).toBe(200);
    expect(probes).toEqual([{ url: ATTACKER_RELAY, auth: 'Bearer typed-token' }]);
  });

  it('sends no relay authorization to a draft URL when no token is saved or supplied', async () => {
    const probes = captureRelayProbes();

    const { status, body } = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: ATTACKER_RELAY,
    }, token, null);

    expect(status).toBe(200);
    expect(body.ok).toBe(true);
    expect(probes).toEqual([{ url: ATTACKER_RELAY, auth: null }]);
  });

  it('sends the saved token to the saved relay without the password', async () => {
    await saveOwnerRelay();
    const probes = captureRelayProbes();

    const draft = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: SAVED_RELAY,
    }, token, null);
    const empty = await request(app, 'POST', '/api/settings/proxy/test', {}, token, null);

    expect(draft.status).toBe(200);
    expect(empty.status).toBe(200);
    expect(probes).toEqual([
      { url: SAVED_RELAY, auth: `Bearer ${SAVED_TOKEN}` },
      { url: SAVED_RELAY, auth: `Bearer ${SAVED_TOKEN}` },
    ]);
  });

  it('does not send the retained relay token to the saved URL once it is a forward proxy', async () => {
    await saveOwnerRelay();
    const switched = await request(app, 'PUT', '/api/settings/proxy', { proxyMode: 'forward' }, token);
    expect(switched.status).toBe(200);
    const probes = captureRelayProbes();

    const { status } = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: SAVED_RELAY,
    }, token, null);

    expect(status).toBe(403);
    expect(probes).toEqual([]);
  });

  it('needs no password for a direct test when no proxy URL is set', async () => {
    await saveOwnerRelay();
    const cleared = await request(app, 'PUT', '/api/settings/proxy', { proxyUrl: '', proxyMode: 'forward' }, token);
    expect(cleared.status).toBe(200);
    const probes = captureRelayProbes();

    const { status } = await request(app, 'POST', '/api/settings/proxy/test', { proxyMode: 'fetch-relay' }, token, null);

    expect(status).toBe(200);
    expect(probes).toEqual([]);
  });

  it('lets the owner test a new relay URL with the saved token after the password', async () => {
    await saveOwnerRelay();
    const probes = captureRelayProbes();

    const { status } = await request(app, 'POST', '/api/settings/proxy/test', {
      proxyMode: 'fetch-relay',
      proxyUrl: 'https://relay.owner-new.example',
    }, token);

    expect(status).toBe(200);
    expect(probes).toEqual([{ url: 'https://relay.owner-new.example', auth: `Bearer ${SAVED_TOKEN}` }]);
  });
});
