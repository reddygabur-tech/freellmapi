import { AsyncLocalStorage } from 'node:async_hooks';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { encrypt } from '../../lib/crypto.js';
import { encryptProxyUrl } from '../../lib/key-proxy.js';
import { getDb, initDb } from '../../db/index.js';
import { seedSearchEngines } from '../helpers/search-engines.js';
import { clearAllCooldowns } from '../../services/ratelimit.js';

// Stand-in for proxy.ts's perKeyProxyStore: withKeyProxy scopes the key's
// proxy URL, and the stubbed proxyFetch records which one was in scope.
const harness = vi.hoisted(() => ({
  store: undefined as unknown as AsyncLocalStorage<string>,
  calls: [] as { url: string; platform?: string; proxy: string | undefined }[],
  respond: (_url: string): Response => new Response('{}'),
}));

vi.mock('../../lib/proxy.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/proxy.js')>();
  const { AsyncLocalStorage: ALS } = await import('node:async_hooks');
  harness.store = new ALS<string>();
  return {
    ...actual,
    withKeyProxy: <T>(proxyUrl: string | undefined, fn: () => T): T => harness.store.run(proxyUrl ?? '', fn),
    proxyFetch: async (url: string, _init?: RequestInit, platform?: string) => {
      harness.calls.push({ url, platform, proxy: harness.store.getStore() });
      return harness.respond(url);
    },
  };
});

const { runRerank } = await import('../../services/rerank.js');
const { runSearch } = await import('../../services/search.js');

function seedKey(platform: string, proxyUrl: string): number {
  const key = encrypt(`${platform}-key`);
  const proxy = encryptProxyUrl(proxyUrl);
  const res = getDb().prepare(`
    INSERT INTO api_keys
      (platform, label, encrypted_key, iv, auth_tag, enabled, status, proxy_encrypted, proxy_iv, proxy_auth_tag)
    VALUES (?, 'proxy-test', ?, ?, ?, 1, 'healthy', ?, ?, ?)
  `).run(platform, key.encrypted, key.iv, key.authTag, proxy.encrypted, proxy.iv, proxy.authTag);
  return Number(res.lastInsertRowid);
}

// #590: a per-key proxy exists so the provider never sees the server's real
// IP next to that key. Rerank and search must honour it like chat does.
describe('rerank and search — per-key proxy override (#590)', () => {
  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
  });

  beforeEach(() => {
    initDb(':memory:');
    clearAllCooldowns(Number.MAX_SAFE_INTEGER);
    harness.calls = [];
  });

  it('sends a rerank request through the Cohere key\'s own proxy', async () => {
    seedKey('cohere', 'socks5://alice:pw@cohere-exit.example:1080');
    harness.respond = () => new Response(JSON.stringify({ results: [{ index: 0, relevance_score: 0.9 }] }), { status: 200 });

    const out = await runRerank(undefined, 'q', ['a']);

    expect(out.platform).toBe('cohere');
    expect(harness.calls).toEqual([
      { url: 'https://api.cohere.com/v2/rerank', platform: 'cohere', proxy: 'socks5://alice:pw@cohere-exit.example:1080' },
    ]);
  });

  it('uses no per-key proxy for a rerank key without one', async () => {
    seedKey('cohere', '');
    harness.respond = () => new Response(JSON.stringify({ results: [{ index: 0, relevance_score: 0.9 }] }), { status: 200 });

    await runRerank(undefined, 'q', ['a']);

    expect(harness.calls).toHaveLength(1);
    expect(harness.calls[0].proxy).toBe('');
  });

  it('sends a search request through the Tavily key\'s own proxy', async () => {
    seedSearchEngines();
    seedKey('tavily', 'http://bob:pw@tavily-exit.example:3128');
    harness.respond = () => new Response(JSON.stringify({
      results: [{ title: 't', url: 'https://example.com', content: 'c', score: 1 }],
    }), { status: 200, headers: { 'content-type': 'application/json' } });

    const out = await runSearch('q', { engine: 'tavily-search' });

    expect(out.provider).toBe('tavily');
    expect(harness.calls).toHaveLength(1);
    expect(harness.calls[0]).toMatchObject({ platform: 'tavily', proxy: 'http://bob:pw@tavily-exit.example:3128' });
  });

  it('switches to each search key\'s own proxy on failover', async () => {
    seedSearchEngines();
    seedKey('tavily', 'http://exit-one.example:3128');
    seedKey('tavily', 'http://exit-two.example:3128');
    let n = 0;
    harness.respond = () => (n++ === 0
      ? new Response('boom', { status: 500 })
      : new Response(JSON.stringify({ results: [{ title: 't', url: 'https://example.com', content: 'c', score: 1 }] }), { status: 200 }));

    await runSearch('q', { engine: 'tavily-search' });

    expect(harness.calls.map(c => c.proxy).sort()).toEqual(['http://exit-one.example:3128', 'http://exit-two.example:3128']);
  });
});
