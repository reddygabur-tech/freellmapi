import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { Agent, fetch as undiciFetch } from 'undici';
import { classifyIp, assessProviderUrl, assertProviderUrlAllowed, isLoopbackOrPrivateUrl, isLoopbackOrPrivateHostname, resolveCallerSuppliedUrl, pinnedLookup, resolveProviderUrl } from '../../lib/url-guard.js';

// SSRF guard for user-supplied custom-provider base URLs (#440). Metadata and
// link-local targets must never be reachable; loopback/private stay allowed by
// default (local Ollama / LM Studio is the app's primary documented use case)
// and flip to blocked under FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS.

afterEach(() => {
  delete process.env.FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS;
});

describe('classifyIp', () => {
  it('classifies cloud metadata addresses', () => {
    expect(classifyIp('169.254.169.254')).toBe('metadata');
    expect(classifyIp('100.100.100.200')).toBe('metadata'); // Alibaba IMDS
    expect(classifyIp('fd00:ec2::254')).toBe('metadata'); // AWS IMDS IPv6
  });

  it('classifies link-local ranges', () => {
    expect(classifyIp('169.254.0.1')).toBe('link-local');
    expect(classifyIp('fe80::1')).toBe('link-local');
  });

  it('classifies loopback', () => {
    expect(classifyIp('127.0.0.1')).toBe('loopback');
    expect(classifyIp('127.8.8.8')).toBe('loopback');
    expect(classifyIp('::1')).toBe('loopback');
    expect(classifyIp('0.0.0.0')).toBe('loopback');
  });

  it('classifies private ranges', () => {
    expect(classifyIp('10.13.13.1')).toBe('private');
    expect(classifyIp('172.16.0.1')).toBe('private');
    expect(classifyIp('172.31.255.255')).toBe('private');
    expect(classifyIp('192.168.1.20')).toBe('private');
    expect(classifyIp('100.64.0.1')).toBe('private'); // CGNAT
    expect(classifyIp('fc00::1')).toBe('private'); // ULA
    expect(classifyIp('fd12:3456::1')).toBe('private');
  });

  it('classifies public addresses and IPv4-mapped IPv6', () => {
    expect(classifyIp('8.8.8.8')).toBe('public');
    expect(classifyIp('172.32.0.1')).toBe('public'); // just past 172.16/12
    expect(classifyIp('2606:4700::1111')).toBe('public');
    expect(classifyIp('::ffff:169.254.169.254')).toBe('metadata'); // mapped
    expect(classifyIp('::ffff:8.8.8.8')).toBe('public');
  });

  it('classifies IPv4-mapped IPv6 in hex form (what the WHATWG URL parser emits)', () => {
    // new URL('http://[::ffff:169.254.169.254]/').hostname === '[::ffff:a9fe:a9fe]'
    // — the dotted form never reaches classifyIp from a URL, only this one.
    expect(classifyIp('::ffff:a9fe:a9fe')).toBe('metadata'); // 169.254.169.254
    expect(classifyIp('::ffff:7f00:1')).toBe('loopback'); // 127.0.0.1
    expect(classifyIp('::ffff:a00:1')).toBe('private'); // 10.0.0.1
    expect(classifyIp('::ffff:808:808')).toBe('public'); // 8.8.8.8
    expect(classifyIp('0:0:0:0:0:ffff:a9fe:a9fe')).toBe('metadata'); // uncompressed
  });

  it('classifies NAT64, IPv4-compatible, and alternate-spelling metadata addresses', () => {
    expect(classifyIp('64:ff9b::a9fe:a9fe')).toBe('metadata'); // NAT64 → 169.254.169.254
    expect(classifyIp('64:ff9b::808:808')).toBe('public'); // NAT64 → 8.8.8.8
    expect(classifyIp('64:ff9b:1::a9fe:a9fe')).toBe('metadata'); // NAT64 local-use prefix → 169.254.169.254
    expect(classifyIp('64:ff9b:1::808:808')).toBe('public'); // NAT64 local-use prefix → 8.8.8.8
    expect(classifyIp('::a9fe:a9fe')).toBe('metadata'); // deprecated v4-compatible form
    expect(classifyIp('192.0.0.192')).toBe('metadata'); // Oracle Cloud legacy IMDS
    expect(classifyIp('fd00:0ec2:0:0:0:0:0:0254')).toBe('metadata'); // AWS IMDS, uncompressed
  });
});

describe('assessProviderUrl', () => {
  it('always blocks cloud metadata targets', async () => {
    const aws = await assessProviderUrl('http://169.254.169.254/latest/meta-data/');
    expect(aws.allowed).toBe(false);
    expect(aws.reason).toMatch(/metadata/);

    const gcp = await assessProviderUrl('http://metadata.google.internal/computeMetadata/v1/');
    expect(gcp.allowed).toBe(false);
    expect(gcp.reason).toMatch(/metadata/);
  });

  it('blocks metadata hostnames written with a trailing dot, even when DNS fails', async () => {
    const dnsDown = async (): Promise<string[]> => {
      throw new Error('lookup failed');
    };
    for (const host of ['metadata.google.internal.', 'metadata.goog.']) {
      const verdict = await assessProviderUrl(`http://${host}/computeMetadata/v1/`, { resolve: dnsDown });
      expect(verdict.allowed, host).toBe(false);
      expect(verdict.reason, host).toMatch(/metadata/);
    }
  });

  it('blocks the NAT64 local-use metadata literal end to end', async () => {
    const verdict = await assessProviderUrl('http://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/');
    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toMatch(/metadata/);
  });

  it('blocks decimal-encoded metadata IPs (URL canonicalisation)', async () => {
    // 2852039166 === 169.254.169.254 — WHATWG URL normalises integer hosts.
    const verdict = await assessProviderUrl('http://2852039166/latest/meta-data/');
    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toMatch(/metadata/);
  });

  it('blocks bracketed IPv4-mapped metadata literals end to end', async () => {
    // The parser rewrites this hostname to the hex form ::ffff:a9fe:a9fe.
    const verdict = await assessProviderUrl('http://[::ffff:169.254.169.254]/latest/meta-data/');
    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toMatch(/metadata/);
  });

  it('blocks hostnames that resolve to metadata or link-local addresses', async () => {
    const verdict = await assessProviderUrl('http://innocent.example.com/v1', {
      resolve: async () => ['169.254.169.254'],
    });
    expect(verdict.allowed).toBe(false);

    const linkLocal = await assessProviderUrl('http://innocent.example.com/v1', {
      resolve: async () => ['1.2.3.4', 'fe80::1'],
    });
    expect(linkLocal.allowed).toBe(false);
  });

  it('allows loopback and private LAN targets by default (local Ollama)', async () => {
    expect((await assessProviderUrl('http://localhost:11434/v1', { resolve: async () => ['127.0.0.1'] })).allowed).toBe(true);
    expect((await assessProviderUrl('http://127.0.0.1:8080/v1')).allowed).toBe(true);
    expect((await assessProviderUrl('http://192.168.1.20:11434/v1')).allowed).toBe(true);
  });

  it('blocks loopback and private targets under FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS', async () => {
    process.env.FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS = 'true';
    expect((await assessProviderUrl('http://127.0.0.1:8080/v1')).allowed).toBe(false);
    expect((await assessProviderUrl('http://192.168.1.20:11434/v1')).allowed).toBe(false);
    expect((await assessProviderUrl('http://10.0.0.5:3000/v1')).allowed).toBe(false);
    // Metadata stays blocked, public stays allowed.
    expect((await assessProviderUrl('http://169.254.169.254/')).allowed).toBe(false);
    const pub = await assessProviderUrl('https://api.example.com/v1', { resolve: async () => ['93.184.216.34'] });
    expect(pub.allowed).toBe(true);
  });

  it('allows public URLs', async () => {
    const verdict = await assessProviderUrl('https://api.example.com/v1', {
      resolve: async () => ['93.184.216.34'],
    });
    expect(verdict.allowed).toBe(true);
  });

  it('rejects non-http(s) protocols and malformed URLs', async () => {
    expect((await assessProviderUrl('ftp://example.com/v1')).allowed).toBe(false);
    expect((await assessProviderUrl('file:///etc/passwd')).allowed).toBe(false);
    expect((await assessProviderUrl('not a url')).allowed).toBe(false);
  });

  it('lets an unresolvable hostname be saved when the caller opts in (offline LAN box)', async () => {
    const verdict = await assessProviderUrl('http://my-offline-box.lan:11434/v1', {
      resolve: async () => { throw new Error('ENOTFOUND'); },
      allowUnresolved: true,
    });
    expect(verdict.allowed).toBe(true);
  });

  // #1875: the request-time check used to fail open, so a lookup failure let
  // fetch() resolve the name itself with nothing classified.
  it('blocks an unresolvable hostname by default (request time)', async () => {
    const verdict = await assessProviderUrl('http://my-offline-box.lan:11434/v1', {
      resolve: async () => { throw new Error('ENOTFOUND'); },
    });
    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toMatch(/could not resolve/);
  });

  it('blocks a hostname whose lookup returns no addresses by default', async () => {
    const verdict = await assessProviderUrl('http://empty.example/v1', { resolve: async () => [] });
    expect(verdict.allowed).toBe(false);
    const saved = await assessProviderUrl('http://empty.example/v1', { resolve: async () => [], allowUnresolved: true });
    expect(saved.allowed).toBe(true);
  });

  it('still blocks a metadata address on the save path even with allowUnresolved', async () => {
    const verdict = await assessProviderUrl('http://evil.example/v1', {
      resolve: async () => ['169.254.169.254'],
      allowUnresolved: true,
    });
    expect(verdict.allowed).toBe(false);
  });

  it('assertProviderUrlAllowed throws for a name that cannot resolve', async () => {
    // .invalid is reserved (RFC 6761) and never resolves.
    await expect(assertProviderUrlAllowed('http://nothing-here.invalid/v1')).rejects.toThrow(/could not resolve/);
  });
});

describe('isLoopbackOrPrivateUrl (#592 local-endpoint cooldown exemption)', () => {
  it('true for loopback and localhost forms', () => {
    expect(isLoopbackOrPrivateUrl('http://127.0.0.1:11434/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://localhost:11434/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://ollama.localhost/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://[::1]:8080/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://0.0.0.0:8080/v1')).toBe(true);
  });

  it('true for RFC1918 / ULA literal addresses', () => {
    expect(isLoopbackOrPrivateUrl('http://192.168.1.50:8080/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://10.0.0.7:11434/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://172.16.4.2:5000/v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://[fd12:3456::1]:8080/v1')).toBe(true);
  });

  it('false for public addresses and hostnames (no DNS — pragmatically non-local)', () => {
    expect(isLoopbackOrPrivateUrl('http://203.0.113.10/v1')).toBe(false);
    expect(isLoopbackOrPrivateUrl('https://api.example.com/v1')).toBe(false);
    expect(isLoopbackOrPrivateUrl('http://my-lan-box.local:11434/v1')).toBe(false); // mDNS: undecidable without DNS
    expect(isLoopbackOrPrivateUrl('https://ollama.com/v1')).toBe(false); // Ollama CLOUD stays protected
  });

  it('false for null/empty/garbage input', () => {
    expect(isLoopbackOrPrivateUrl(null)).toBe(false);
    expect(isLoopbackOrPrivateUrl(undefined)).toBe(false);
    expect(isLoopbackOrPrivateUrl('')).toBe(false);
    expect(isLoopbackOrPrivateUrl('not a url')).toBe(false);
  });

  // The FQDN spelling resolves exactly like the bare name, so it must not slip
  // through as "some public host" (#951 — it would then get proxied).
  it('true for the trailing-dot FQDN spelling of localhost', () => {
    expect(isLoopbackOrPrivateUrl('http://localhost./v1')).toBe(true);
    expect(isLoopbackOrPrivateUrl('http://ollama.localhost./v1')).toBe(true);
  });
});

describe('isLoopbackOrPrivateHostname (hostname half, used by the proxy router)', () => {
  it('matches the same classes as the URL form', () => {
    expect(isLoopbackOrPrivateHostname('127.0.0.2')).toBe(true);
    expect(isLoopbackOrPrivateHostname('0.0.0.0')).toBe(true);
    expect(isLoopbackOrPrivateHostname('[::1]')).toBe(true);
    expect(isLoopbackOrPrivateHostname('::1')).toBe(true);
    expect(isLoopbackOrPrivateHostname('LocalHost')).toBe(true);
    expect(isLoopbackOrPrivateHostname('localhost.')).toBe(true);
    expect(isLoopbackOrPrivateHostname('ollama.localhost')).toBe(true);
    expect(isLoopbackOrPrivateHostname('192.168.1.20')).toBe(true);
    expect(isLoopbackOrPrivateHostname('10.0.0.5')).toBe(true);
    expect(isLoopbackOrPrivateHostname('[fd12:3456::1]')).toBe(true);
  });

  it('false for public hosts and names it cannot decide without DNS', () => {
    expect(isLoopbackOrPrivateHostname('api.openai.com')).toBe(false);
    expect(isLoopbackOrPrivateHostname('203.0.113.10')).toBe(false);
    expect(isLoopbackOrPrivateHostname('notlocalhost')).toBe(false);
    expect(isLoopbackOrPrivateHostname('my-lan-box.local')).toBe(false);
    expect(isLoopbackOrPrivateHostname('')).toBe(false);
  });
});

describe('resolveCallerSuppliedUrl (strict policy for caller-supplied URLs)', () => {
  const resolveTo = (...addrs: string[]) => async () => addrs;

  it.each([
    'http://127.0.0.1/',
    'http://10.0.0.5/',
    'http://172.16.0.1/',
    'http://192.168.1.10/admin/config',
    'http://100.64.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/',
    'http://[fd12::1]/',
    'http://[fe80::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://0.0.0.0/',
    'http://localhost/',
    'http://app.localhost/',
    'http://metadata.google.internal/',
    'file:///etc/passwd',
  ])('refuses %s with FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS unset', async (url) => {
    delete process.env.FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS;
    expect((await resolveCallerSuppliedUrl(url)).allowed).toBe(false);
  });

  it('refuses a hostname when any resolved address is not public', async () => {
    const v = await resolveCallerSuppliedUrl('http://rebind.example/', { resolve: resolveTo('203.0.113.5', '169.254.169.254') });
    expect(v).toMatchObject({ allowed: false });
    const p = await resolveCallerSuppliedUrl('http://lan.example/', { resolve: resolveTo('10.0.0.5') });
    expect(p).toMatchObject({ allowed: false });
  });

  it('refuses an unresolvable hostname', async () => {
    const v = await resolveCallerSuppliedUrl('http://nowhere.example/', { resolve: async () => { throw new Error('ENOTFOUND'); } });
    expect(v.allowed).toBe(false);
  });

  it('allows a public host and returns the vetted addresses', async () => {
    const v = await resolveCallerSuppliedUrl('https://images.example/cat.png', { resolve: resolveTo('203.0.113.5', '2001:db8::1') });
    expect(v).toEqual({ allowed: true, addresses: ['203.0.113.5', '2001:db8::1'] });
    expect(await resolveCallerSuppliedUrl('http://198.51.100.7/x.png')).toEqual({ allowed: true, addresses: ['198.51.100.7'] });
  });
});

describe('pinnedLookup', () => {
  it('answers only with the vetted addresses, filtered by family', () => {
    const lookup = pinnedLookup(['203.0.113.5', '2001:db8::1']);
    lookup('anything.example', { all: true }, (err, addrs) => {
      expect(err).toBeNull();
      expect(addrs).toEqual([{ address: '203.0.113.5', family: 4 }, { address: '2001:db8::1', family: 6 }]);
    });
    lookup('anything.example', { family: 6 }, (err, addr, family) => {
      expect(err).toBeNull();
      expect([addr, family]).toEqual(['2001:db8::1', 6]);
    });
    lookup('anything.example', 4, (err, addr) => expect(addr).toBe('203.0.113.5'));
    pinnedLookup(['203.0.113.5'])('x', { family: 6 }, (err) => expect(err?.code).toBe('ENOTFOUND'));
  });

  it('makes an undici Agent connect to the pinned address instead of resolving the hostname', async () => {
    const server = http.createServer((_req, res) => res.end('pinned'));
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    const { port } = server.address() as AddressInfo;
    const agent = new Agent({ connect: { lookup: pinnedLookup(['127.0.0.1']) as never } });
    try {
      // .invalid never resolves (RFC 6761), so success proves the pinned lookup was used.
      const res = await undiciFetch(`http://pinned-host.invalid:${port}/`, { dispatcher: agent });
      expect(await res.text()).toBe('pinned');
    } finally {
      await agent.close();
      await new Promise<void>(r => server.close(() => r()));
    }
  });
});

describe('resolveProviderUrl', () => {
  it('resolves once and returns the vetted addresses, so a rebound second answer is never used', async () => {
    const resolve = vi.fn()
      .mockResolvedValueOnce(['203.0.113.7'])
      .mockResolvedValue(['169.254.169.254']);
    const v = await resolveProviderUrl('https://rebind.example/v1', { resolve, blockPrivate: false });
    expect(v).toEqual({ allowed: true, addresses: ['203.0.113.7'], isIpLiteral: false });
    expect(resolve).toHaveBeenCalledTimes(1);
    if (!v.allowed) throw new Error('unreachable');
    pinnedLookup(v.addresses)('rebind.example', { all: true }, (err, addrs) => {
      expect(err).toBeNull();
      expect(addrs).toEqual([{ address: '203.0.113.7', family: 4 }]);
    });
  });

  it('refuses when any resolved address is blocked or not an IP', async () => {
    const r = (...a: string[]) => async () => a;
    expect(await resolveProviderUrl('https://x.example', { resolve: r('203.0.113.7', '169.254.169.254') }))
      .toMatchObject({ allowed: false, reason: expect.stringMatching(/metadata/) });
    expect(await resolveProviderUrl('https://x.example', { resolve: r('not-an-ip') }))
      .toMatchObject({ allowed: false, reason: expect.stringMatching(/invalid address/) });
    expect(await resolveProviderUrl('http://10.0.0.5', { blockPrivate: true }))
      .toMatchObject({ allowed: false });
  });

  it('resolves an absolute (trailing-dot) hostname as written, so the pinned address is the FQDN\'s', async () => {
    const resolve = vi.fn().mockResolvedValue(['203.0.113.7']);
    await resolveProviderUrl('https://llm.example./v1', { resolve, blockPrivate: false });
    expect(resolve).toHaveBeenCalledWith('llm.example.');
  });

  it('marks IP literals so no DNS pinning is needed', async () => {
    expect(await resolveProviderUrl('http://192.168.1.20:11434/v1', { blockPrivate: false }))
      .toEqual({ allowed: true, addresses: ['192.168.1.20'], isIpLiteral: true });
  });
});
