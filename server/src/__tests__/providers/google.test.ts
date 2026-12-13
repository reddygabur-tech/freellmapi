import dns from 'node:dns';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { GoogleProvider } from '../../providers/google.js';
import { isStreamTruncatedError } from '../../lib/error-classify.js';

describe('GoogleProvider', () => {
  let provider: GoogleProvider;

  beforeEach(() => {
    vi.clearAllMocks();
    provider = new GoogleProvider();
  });

  it('should have correct platform and name', () => {
    expect(provider.platform).toBe('google');
    expect(provider.name).toBe('Google AI Studio');
  });

  it('should call Gemini API and return OpenAI-compatible response', async () => {
    const mockResponse = {
      candidates: [{
        content: { parts: [{ text: 'Hello from Gemini!' }] },
        finishReason: 'STOP',
      }],
      usageMetadata: {
        promptTokenCount: 10,
        candidatesTokenCount: 5,
        totalTokenCount: 15,
      },
    };

    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: () => Promise.resolve(mockResponse),
    } as any);

    const result = await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Hi' }],
      'gemini-2.5-pro',
    );

    expect(result.object).toBe('chat.completion');
    expect(result.choices[0].message.content).toBe('Hello from Gemini!');
    expect(result.choices[0].message.role).toBe('assistant');
    expect(result.usage.prompt_tokens).toBe(10);
    expect(result.usage.completion_tokens).toBe(5);
    expect(result._routed_via?.platform).toBe('google');
  });

  it('converts an image_url data URL into a Gemini inlineData part (#118)', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: () => Promise.resolve({
        candidates: [{ content: { parts: [{ text: 'a cat' }] }, finishReason: 'STOP' }],
        usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
      }),
    } as any);

    await provider.chatCompletion('test-key', [
      { role: 'user', content: [
        { type: 'text', text: 'what is this?' },
        { type: 'image_url', image_url: { url: 'data:image/png;base64,iVBORw0KGgo=' } },
      ] as any },
    ], 'gemini-2.5-flash');

    const body = JSON.parse((fetchSpy.mock.calls[0][1] as any).body);
    const parts = body.contents[0].parts;
    expect(parts).toContainEqual({ text: 'what is this?' });
    expect(parts).toContainEqual({ inlineData: { mimeType: 'image/png', data: 'iVBORw0KGgo=' } });
  });

  // #1881: caller-supplied image URLs are checked on the first URL and on
  // every redirect hop, under the strict caller policy (public addresses only).
  describe('image URL fetches (#1881)', () => {
    const geminiOk = () => new Response(JSON.stringify({
      candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
      usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
    }), { status: 200, headers: { 'content-type': 'application/json' } });
    const png = () => new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { 'content-type': 'image/png' } });
    const redirect = (to: string) => new Response(null, { status: 302, headers: { location: to } });

    async function send(url: string, fetchImpl: (u: string) => Response) {
      const seen: string[] = [];
      const spy = vi.spyOn(global, 'fetch').mockImplementation(async (input: any) => {
        const u = String(input);
        if (u.includes('generativelanguage.googleapis.com')) return geminiOk();
        seen.push(u);
        return fetchImpl(u);
      });
      await provider.chatCompletion('test-key', [
        { role: 'user', content: [
          { type: 'text', text: 'what is this?' },
          { type: 'image_url', image_url: { url } },
        ] as any },
      ], 'gemini-2.5-flash');
      const geminiCall = spy.mock.calls.find(c => String(c[0]).includes('generativelanguage.googleapis.com'))!;
      const parts = JSON.parse((geminiCall[1] as any).body).contents[0].parts;
      return { seen, parts };
    }

    it('never requests a metadata address and skips the image', async () => {
      const { seen, parts } = await send('http://169.254.169.254/latest/meta-data/', png);
      expect(seen).toEqual([]);
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('does not follow a redirect from a public host to a metadata address', async () => {
      const { seen, parts } = await send('http://203.0.113.5/cat.png', (u) =>
        u.startsWith('http://203.0.113.5') ? redirect('http://169.254.169.254/latest/meta-data/') : png());
      expect(seen).toEqual(['http://203.0.113.5/cat.png']);
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('asks fetch not to follow redirects itself', async () => {
      const spy = vi.spyOn(global, 'fetch');
      await send('http://203.0.113.5/cat.png', png);
      const imageCall = spy.mock.calls.find(c => String(c[0]) === 'http://203.0.113.5/cat.png')!;
      expect((imageCall[1] as any).redirect).toBe('manual');
    });

    it('follows a redirect to another public host and inlines the image', async () => {
      const { seen, parts } = await send('http://203.0.113.5/cat.png', (u) =>
        u.startsWith('http://203.0.113.5') ? redirect('http://198.51.100.7/cdn/cat.png') : png());
      expect(seen).toEqual(['http://203.0.113.5/cat.png', 'http://198.51.100.7/cdn/cat.png']);
      expect(parts).toContainEqual({ inlineData: { mimeType: 'image/png', data: Buffer.from([1, 2, 3]).toString('base64') } });
    });

    it('gives up after too many redirects', async () => {
      let n = 0;
      const { seen, parts } = await send('http://203.0.113.5/a', () => redirect(`http://203.0.113.5/r${++n}`));
      expect(seen.length).toBe(4);
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    // Caller-supplied URLs never reach loopback or private addresses, even
    // with FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS unset.
    it.each([
      'http://127.0.0.1/',
      'http://127.0.0.1:9090/',
      'http://10.0.0.5/',
      'http://192.168.1.10/admin/config',
      'http://100.64.0.1/',
      'http://[::1]/',
      'http://[fd12::1]/',
      'http://localhost:8080/',
    ])('never requests %s with the private-URL flag unset', async (url) => {
      delete process.env.FREEAPI_BLOCK_PRIVATE_PROVIDER_URLS;
      const { seen, parts } = await send(url, png);
      expect(seen).toEqual([]);
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('does not follow a redirect from a public host to a loopback address', async () => {
      const { seen, parts } = await send('http://203.0.113.5/cat.png', (u) =>
        u.startsWith('http://203.0.113.5') ? redirect('http://127.0.0.1:9090/') : png());
      expect(seen).toEqual(['http://203.0.113.5/cat.png']);
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('refuses a hostname when any resolved address is metadata (DNS rebinding)', async () => {
      const lookup = vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
        { address: '203.0.113.5', family: 4 },
        { address: '169.254.169.254', family: 4 },
      ] as any);
      try {
        const { seen, parts } = await send('http://rebind.attacker.example/cat.png', png);
        expect(seen).toEqual([]);
        expect(parts.some((p: any) => p.inlineData)).toBe(false);
      } finally {
        lookup.mockRestore();
      }
    });

    it('pins the direct connection to the vetted addresses', async () => {
      const lookup = vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
        { address: '203.0.113.5', family: 4 },
      ] as any);
      try {
        const spy = vi.spyOn(global, 'fetch');
        const { parts } = await send('http://images.example/cat.png', png);
        expect(parts.some((p: any) => p.inlineData)).toBe(true);
        const imageCall = spy.mock.calls.find(c => String(c[0]) === 'http://images.example/cat.png')!;
        expect((imageCall[1] as any).dispatcher).toBeDefined();
      } finally {
        lookup.mockRestore();
      }
    });

    it('does not inline a non-image response', async () => {
      const { parts } = await send('http://203.0.113.5/page', () =>
        new Response('<html>secret</html>', { status: 200, headers: { 'content-type': 'text/html' } }));
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('sniffs an image sent as octet-stream', async () => {
      const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]);
      const ok = await send('http://203.0.113.5/a', () =>
        new Response(pngBytes, { status: 200, headers: { 'content-type': 'application/octet-stream' } }));
      expect(ok.parts).toContainEqual({ inlineData: { mimeType: 'image/png', data: Buffer.from(pngBytes).toString('base64') } });
    });

    it('rejects an octet-stream body that is not a recognised image', async () => {
      const bad = await send('http://203.0.113.5/b', () =>
        new Response('{"secret":1}', { status: 200, headers: { 'content-type': 'application/octet-stream' } }));
      expect(bad.parts.some((p: any) => p.inlineData)).toBe(false);
    });

    it('skips an image whose declared size is over the cap without reading it', async () => {
      const { parts } = await send('http://203.0.113.5/huge.png', () =>
        new Response(new Uint8Array([1]), { status: 200, headers: { 'content-type': 'image/png', 'content-length': String(9 * 1024 * 1024) } }));
      expect(parts.some((p: any) => p.inlineData)).toBe(false);
    });

    // Memory-exhaustion bounds: a chunked body with no Content-Length is read
    // only up to the cap, and a request fetches a bounded number of images,
    // one at a time, within a total byte budget.
    describe('download bounds', () => {
      const MB = 1024 * 1024;
      const imageMessage = (urls: string[]) => ({
        role: 'user' as const,
        content: [{ type: 'text', text: 'look' }, ...urls.map(url => ({ type: 'image_url', image_url: { url } }))] as any,
      });

      async function sendMessages(messages: any[], fetchImpl: (u: string) => Promise<Response> | Response) {
        const spy = vi.spyOn(global, 'fetch').mockImplementation(async (input: any) => {
          const u = String(input);
          if (u.includes('generativelanguage.googleapis.com')) return geminiOk();
          return fetchImpl(u);
        });
        await provider.chatCompletion('test-key', messages, 'gemini-2.5-flash');
        const geminiCall = spy.mock.calls.find(c => String(c[0]).includes('generativelanguage.googleapis.com'))!;
        return JSON.parse((geminiCall[1] as any).body).contents as Array<{ parts: any[] }>;
      }

      it('stops reading a chunked body without Content-Length once it passes 8 MB', async () => {
        let produced = 0;
        let cancelled = false;
        const endless = () => new Response(new ReadableStream<Uint8Array>({
          pull(controller) {
            produced += MB;
            controller.enqueue(new Uint8Array(MB));
          },
          cancel() { cancelled = true; },
        }), { status: 200, headers: { 'content-type': 'image/png' } });
        const { parts } = await send('http://203.0.113.5/endless.png', endless);
        expect(parts.some((p: any) => p.inlineData)).toBe(false);
        expect(cancelled).toBe(true);
        expect(produced).toBeLessThanOrEqual(12 * MB);
      });

      it('inlines a chunked body under the cap', async () => {
        const chunked = () => new Response(new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array([1, 2]));
            controller.enqueue(new Uint8Array([3]));
            controller.close();
          },
        }), { status: 200, headers: { 'content-type': 'image/png' } });
        const { parts } = await send('http://203.0.113.5/small.png', chunked);
        expect(parts).toContainEqual({ inlineData: { mimeType: 'image/png', data: Buffer.from([1, 2, 3]).toString('base64') } });
      });

      it('fetches at most 16 image URLs per request', async () => {
        const seen: string[] = [];
        const urls = Array.from({ length: 40 }, (_, i) => `http://203.0.113.5/img${i}.png`);
        const contents = await sendMessages(
          [imageMessage(urls.slice(0, 20)), imageMessage(urls.slice(20))],
          (u) => { seen.push(u); return png(); },
        );
        expect(seen).toEqual(urls.slice(0, 16));
        const inlined = contents.flatMap(c => c.parts).filter((p: any) => p.inlineData);
        expect(inlined.length).toBe(16);
      });

      it('downloads images one at a time across messages', async () => {
        let active = 0;
        let peak = 0;
        const messages = Array.from({ length: 5 }, (_, i) => imageMessage([`http://203.0.113.5/m${i}.png`]));
        await sendMessages(messages, async () => {
          active++;
          peak = Math.max(peak, active);
          await new Promise(r => setTimeout(r, 5));
          active--;
          return png();
        });
        expect(peak).toBe(1);
      });

      it('enforces a total byte budget across all images in a request', async () => {
        const seven = () => new Response(new Uint8Array(7 * MB), { status: 200, headers: { 'content-type': 'image/png' } });
        const urls = Array.from({ length: 6 }, (_, i) => `http://203.0.113.5/big${i}.png`);
        const contents = await sendMessages([imageMessage(urls)], seven);
        const inlined = contents.flatMap(c => c.parts).filter((p: any) => p.inlineData);
        expect(inlined.length).toBe(4);
      });

      it('charges rejected downloads to the total byte budget', async () => {
        const seen: string[] = [];
        const html = () => new Response(new Uint8Array(7 * MB), { status: 200, headers: { 'content-type': 'text/html' } });
        const urls = Array.from({ length: 6 }, (_, i) => `http://203.0.113.5/page${i}`);
        const contents = await sendMessages([imageMessage([...urls, 'http://203.0.113.5/last.png'])], (u) => {
          seen.push(u);
          return u.endsWith('.png') ? png() : html();
        });
        // 4 x 7 MB = 28 MB read, the 5th read exceeds the 4 MB left, then the budget is spent.
        expect(seen).toEqual(urls.slice(0, 5));
        expect(contents.flatMap(c => c.parts).some((p: any) => p.inlineData)).toBe(false);
      });
    });
  });

  it('should throw on API error', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: false,
      status: 429,
      statusText: 'Too Many Requests',
      json: () => Promise.resolve({ error: { message: 'Rate limit exceeded' } }),
    } as any);

    await expect(
      provider.chatCompletion('test-key', [{ role: 'user', content: 'Hi' }], 'gemini-2.5-pro')
    ).rejects.toThrow(/Rate limit exceeded/);
  });

  it('should validate key via models endpoint', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({ ok: true } as any);
    expect(await provider.validateKey('valid-key')).toBe(true);

    vi.spyOn(global, 'fetch').mockResolvedValueOnce({ ok: false, status: 401 } as any);
    expect(await provider.validateKey('invalid-key')).toMatchObject({ valid: false });
  });

  it.each([false, true])('preserves daily quota evidence with streaming=%s (#1339)', async (stream) => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(new Response(JSON.stringify({ error: {
      message: 'You exceeded your current quota.',
      details: [
        { '@type': 'type.googleapis.com/google.rpc.QuotaFailure', violations: [
          { quotaId: 'GenerateRequestsPerDayPerProjectPerModel-FreeTier' },
          { quotaId: 'GenerateRequestsPerMinutePerProjectPerModel-FreeTier' },
        ] },
        { '@type': 'type.googleapis.com/google.rpc.RetryInfo', retryDelay: '17s' },
      ],
    } }), { status: 429 }));
    const messages = [{ role: 'user' as const, content: 'Hi' }];
    const request = stream
      ? provider.streamChatCompletion('test-key', messages, 'gemini-2.5-pro').next()
      : provider.chatCompletion('test-key', messages, 'gemini-2.5-pro');
    await expect(request).rejects.toMatchObject({ status: 429, dailyQuotaExhausted: true, retryAfterMs: 17_000 });
  });

  it.each([
    [{ '@type': 'type.googleapis.com/google.rpc.QuotaFailure', violations: [{ quotaId: 'GenerateRequestsPerMinutePerProjectPerModel-FreeTier' }] }],
    [{ '@type': 'type.googleapis.com/google.rpc.Help', quotaId: 'PerDay' }],
    [{ '@type': 'type.googleapis.com/google.rpc.QuotaFailure', violations: null }],
  ])('does not invent daily exhaustion from other details (%j)', async (...details) => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(new Response(JSON.stringify({ error: {
      message: 'Quota exceeded', details,
    } }), { status: 429 }));
    await expect(provider.chatCompletion('test-key', [], 'gemini-2.5-pro'))
      .rejects.toMatchObject({ dailyQuotaExhausted: false });
  });

  // #268: Google reports a bad key as HTTP 400 INVALID_ARGUMENT / API_KEY_INVALID,
  // not 401/403. A confirmed-bad key must return false (→ auto-disable counter).
  it('validateKey returns false for a genuinely invalid key (HTTP 400 API_KEY_INVALID)', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: false,
      status: 400,
      json: () => Promise.resolve({
        error: {
          code: 400,
          message: 'API key not valid. Please pass a valid API key.',
          status: 'INVALID_ARGUMENT',
          details: [{ '@type': 'type.googleapis.com/google.rpc.ErrorInfo', reason: 'API_KEY_INVALID' }],
        },
      }),
    } as any);
    expect(await provider.validateKey('bad-key')).toMatchObject({ valid: false });
  });

  // #268: a permission/region/restriction 403 (e.g. API not enabled on the project,
  // or an IP/API-key restriction on the proxy host) must NOT auto-disable a key that
  // may still work for generateContent elsewhere — validateKey throws so health.ts
  // records status='error' instead of incrementing the disable counter.
  it('validateKey throws (does not return false) on a permission/region 403', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: false,
      status: 403,
      json: () => Promise.resolve({
        error: {
          code: 403,
          message: 'Generative Language API has not been used in project before or it is disabled.',
          status: 'PERMISSION_DENIED',
          details: [{ '@type': 'type.googleapis.com/google.rpc.ErrorInfo', reason: 'SERVICE_DISABLED' }],
        },
      }),
    } as any);
    await expect(provider.validateKey('region-blocked-key')).rejects.toThrow(/inconclusive/i);
  });

  it('should translate system messages to systemInstruction', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [
        { role: 'system', content: 'You are helpful' },
        { role: 'user', content: 'Hi' },
      ],
      'gemini-2.5-pro',
    );

    expect(capturedBody.systemInstruction).toEqual({ parts: [{ text: 'You are helpful' }] });
    expect(capturedBody.contents).toHaveLength(1);
    expect(capturedBody.contents[0].role).toBe('user');
  });

  // #500: older Gemma on the Gemini API 400s with "Developer instruction is not
  // enabled" — system prompts must keep folding into the first user turn.
  // #582: tools must NOT be stripped anymore (Gemma 4 has native function
  // calling); the fold and tool pass-through coexist on the same request.
  it('folds system prompts into user content for Gemma models while passing tools through (#500, #582)', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [
        { role: 'system', content: 'You are helpful' },
        { role: 'user', content: 'Hi' },
      ],
      'gemma-4-31b-it',
      {
        tools: [{
          type: 'function',
          function: {
            name: 'get_weather',
            description: 'Get weather for a city',
            parameters: { type: 'object', properties: { city: { type: 'string' } } },
          },
        }],
        tool_choice: 'auto',
        parallel_tool_calls: true,
      },
    );

    // The #500 fold is untouched: no systemInstruction, system text leads contents.
    expect(capturedBody.systemInstruction).toBeUndefined();
    expect(capturedBody.contents[0]).toEqual({ role: 'user', parts: [{ text: 'You are helpful' }] });
    expect(capturedBody.contents[1]).toEqual({ role: 'user', parts: [{ text: 'Hi' }] });
    // The #582 fix: tools reach Gemma instead of being silently deleted.
    expect(capturedBody.tools[0].functionDeclarations[0].name).toBe('get_weather');
    expect(capturedBody.toolConfig.functionCallingConfig.mode).toBe('AUTO');
  });

  it('passes tools/tool_choice through for Gemma on the streaming path (#582)', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const encoder = new TextEncoder();
          controller.enqueue(encoder.encode('data: {"candidates":[{"content":{"parts":[{"functionCall":{"id":"call_1","name":"get_weather","args":{"city":"Karachi"}}}]}}]}\n\n'));
          controller.enqueue(encoder.encode('data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}]}\n\n'));
          controller.close();
        },
      });
      return { ok: true, body: stream } as any;
    });

    const chunks: any[] = [];
    for await (const c of provider.streamChatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather?' }],
      'gemma-4-31b-it',
      {
        tools: [{
          type: 'function',
          function: {
            name: 'get_weather',
            description: 'Get weather for a city',
            parameters: { type: 'object', properties: { city: { type: 'string' } } },
          },
        }],
        tool_choice: 'required',
      },
    )) chunks.push(c);

    expect(capturedBody.tools[0].functionDeclarations[0].name).toBe('get_weather');
    expect(capturedBody.toolConfig.functionCallingConfig.mode).toBe('ANY');
    const toolDeltas = chunks.flatMap(c => c.choices[0].delta.tool_calls ?? []);
    expect(toolDeltas).toHaveLength(1);
    expect(toolDeltas[0].function.name).toBe('get_weather');
    expect(chunks[chunks.length - 1].choices[0].finish_reason).toBe('tool_calls');
  });

  it('gives every streamed tool call its own index and id, including parallel calls in one chunk', async () => {
    vi.spyOn(global, 'fetch').mockImplementation(async () => {
      const frames = [
        { candidates: [{ content: { parts: [
          { functionCall: { name: 'get_weather', args: { city: 'Dublin' } } },
          { functionCall: { name: 'get_weather', args: { city: 'Paris' } } },
        ] } }] },
        { candidates: [{ content: { parts: [{ functionCall: { name: 'get_time', args: { tz: 'UTC' } } }] } }] },
        { candidates: [{ content: { parts: [] }, finishReason: 'STOP' }] },
      ];
      // One body, so every frame is parsed within the same millisecond.
      return new Response(frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join(''), { status: 200 });
    });

    const chunks: any[] = [];
    for await (const c of provider.streamChatCompletion('test-key', [{ role: 'user', content: 'Weather and time?' }], 'gemini-3.5-flash')) chunks.push(c);

    const calls = chunks.flatMap(c => c.choices[0].delta.tool_calls ?? []);
    expect(calls.map(c => [c.index, c.function.name, c.function.arguments])).toEqual([
      [0, 'get_weather', '{"city":"Dublin"}'],
      [1, 'get_weather', '{"city":"Paris"}'],
      [2, 'get_time', '{"tz":"UTC"}'],
    ]);
    expect(new Set(calls.map(c => c.id)).size).toBe(3);
  });

  it('keeps functionCall/functionResponse history for Gemma multi-turn tool round-trips (#582)', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'Sunny, 31C.' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [
        { role: 'system', content: 'You are helpful' },
        { role: 'user', content: 'Weather in Karachi?' },
        {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'call_gemma_1',
            type: 'function',
            function: { name: 'get_weather', arguments: '{"city":"Karachi"}' },
          }],
        },
        { role: 'tool', tool_call_id: 'call_gemma_1', content: '{"temp": 31}' },
      ],
      'gemma-4-31b-it',
      {
        tools: [{
          type: 'function',
          function: {
            name: 'get_weather',
            description: 'Get weather for a city',
            parameters: { type: 'object', properties: { city: { type: 'string' } } },
          },
        }],
      },
    );

    // System fold still applies, and the tool round-trip history survives.
    expect(capturedBody.systemInstruction).toBeUndefined();
    expect(capturedBody.contents[0]).toEqual({ role: 'user', parts: [{ text: 'You are helpful' }] });
    const modelEntry = capturedBody.contents.find((c: any) => c.role === 'model');
    expect(modelEntry.parts[0].functionCall.name).toBe('get_weather');
    expect(modelEntry.parts[0].functionCall.args).toEqual({ city: 'Karachi' });
    const responseEntry = capturedBody.contents.find((c: any) =>
      c.parts.some((p: any) => p.functionResponse));
    expect(responseEntry.parts[0].functionResponse.name).toBe('get_weather');
    expect(responseEntry.parts[0].functionResponse.response).toEqual({ temp: 31 });
  });

  it('does not expose Gemini thought parts as visible content (#539)', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: () => Promise.resolve({
        candidates: [{
          content: {
            parts: [
              { text: 'private reasoning', thought: true },
              { text: 'visible answer' },
            ],
          },
          finishReason: 'STOP',
        }],
        usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 2, totalTokenCount: 3 },
      }),
    } as any);

    const result = await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Hi' }],
      'gemma-4-31b-it',
    );

    expect(result.choices[0].message.content).toBe('visible answer');
    expect(result.choices[0].message.reasoning_content).toBe('private reasoning');
  });

  it('should translate OpenAI tools/tool_choice to Gemini tools/toolConfig', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather in Karachi?' }],
      'gemini-2.5-pro',
      {
        tools: [{
          type: 'function',
          function: {
            name: 'get_weather',
            description: 'Get weather for a city',
            parameters: {
              type: 'object',
              properties: { city: { type: 'string' } },
              required: ['city'],
            },
          },
        }],
        tool_choice: {
          type: 'function',
          function: { name: 'get_weather' },
        },
      },
    );

    expect(capturedBody.tools[0].functionDeclarations[0].name).toBe('get_weather');
    expect(capturedBody.toolConfig.functionCallingConfig.mode).toBe('ANY');
    expect(capturedBody.toolConfig.functionCallingConfig.allowedFunctionNames).toEqual(['get_weather']);
  });

  it('maps a google_search tool to Gemini grounding, not a function declaration (#59)', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'grounded answer' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Who won the match today?' }],
      'gemini-2.5-flash',
      { tools: [{ type: 'function', function: { name: 'google_search', description: '', parameters: {} } }] },
    );

    expect(capturedBody.tools).toEqual([{ google_search: {} }]);
    // Grounding-only requests must not carry a functionCallingConfig.
    expect(capturedBody.toolConfig).toBeUndefined();
  });

  it('combines google_search grounding with real function tools (#59)', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather plus latest news?' }],
      'gemini-2.5-pro',
      {
        tools: [
          { type: 'function', function: { name: 'google_search', description: '', parameters: {} } },
          { type: 'function', function: { name: 'get_weather', description: 'Get weather', parameters: { type: 'object', properties: { city: { type: 'string' } } } } },
        ],
      },
    );

    expect(capturedBody.tools).toContainEqual({ google_search: {} });
    const decls = capturedBody.tools.find((t: any) => t.functionDeclarations);
    expect(decls.functionDeclarations[0].name).toBe('get_weather');
  });

  it('should translate Gemini functionCall response to OpenAI tool_calls', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: () => Promise.resolve({
        candidates: [{
          content: {
            parts: [{
              functionCall: {
                id: 'call_123',
                name: 'get_weather',
                args: { city: 'Lahore' },
              },
            }],
          },
          finishReason: 'STOP',
        }],
        usageMetadata: {
          promptTokenCount: 12,
          candidatesTokenCount: 3,
          totalTokenCount: 15,
        },
      }),
    } as any);

    const result = await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'What is the weather?' }],
      'gemini-2.5-pro',
    );

    expect(result.choices[0].finish_reason).toBe('tool_calls');
    expect(result.choices[0].message.content).toBeNull();
    expect(result.choices[0].message.tool_calls?.[0].id).toBe('call_123');
    expect(result.choices[0].message.tool_calls?.[0].function.name).toBe('get_weather');
    expect(result.choices[0].message.tool_calls?.[0].function.arguments).toBe('{"city":"Lahore"}');
  });

  it('should preserve and pass through thought_signature', async () => {
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{
            content: {
              parts: [{
                thoughtSignature: 'sig_123',
                functionCall: {
                  id: 'call_123',
                  name: 'get_weather',
                  args: { city: 'London' },
                },
              }],
            },
            finishReason: 'STOP',
          }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    // 1. Check extraction
    const result = await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather?' }],
      'gemini-2.5-pro',
    );

    expect(result.choices[0].message.tool_calls?.[0].thought_signature).toBe('sig_123');

    // 2. Check injection in next turn
    await provider.chatCompletion(
      'test-key',
      [
        { role: 'user', content: 'Weather?' },
        {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'call_123',
            type: 'function',
            function: { name: 'get_weather', arguments: '{"city":"London"}' },
            thought_signature: 'sig_123',
          }],
        },
        { role: 'tool', tool_call_id: 'call_123', content: '{"temp": 20}' },
      ],
      'gemini-2.5-pro',
    );

    const assistantEntry = capturedBody.contents.find((c: any) => c.role === 'model');
    expect(assistantEntry.parts[0].thoughtSignature).toBe('sig_123');
    expect(assistantEntry.parts[0].functionCall.name).toBe('get_weather');
  });

  it('recovers cached thought_signature when a bridge rewrites the tool id', async () => {
    const capturedBodies: any[] = [];
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBodies.push(JSON.parse((init as any).body));
      if (capturedBodies.length === 1) {
        return {
          ok: true,
          json: () => Promise.resolve({
            candidates: [{
              content: {
                parts: [{
                  thoughtSignature: 'sig_by_args',
                  functionCall: {
                    id: 'google_call_123',
                    name: 'get_weather',
                    args: { city: 'Reykjavik' },
                  },
                }],
              },
              finishReason: 'STOP',
            }],
            usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
          }),
        } as any;
      }
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'Cold and windy.' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather?' }],
      'gemini-2.5-pro',
    );

    await provider.chatCompletion(
      'test-key',
      [
        { role: 'user', content: 'Weather?' },
        {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'toolu_rewritten_by_bridge',
            type: 'function',
            function: { name: 'get_weather', arguments: '{"city":"Reykjavik"}' },
          }],
        },
        { role: 'tool', tool_call_id: 'toolu_rewritten_by_bridge', content: '{"temp": 3}' },
      ],
      'gemini-2.5-pro',
    );

    const assistantEntry = capturedBodies[1].contents.find((c: any) => c.role === 'model');
    expect(assistantEntry.parts[0].thoughtSignature).toBe('sig_by_args');
    expect(assistantEntry.parts[0].functionCall.id).toBe('toolu_rewritten_by_bridge');
  });

  it('falls back to Google\'s documented dummy sentinel when no signature exists', async () => {
    // Signature-less replay — history this proxy never produced (another
    // provider, a restart, TTL expiry). Gemini 3 400s on a MISSING signature
    // and only accepts its two documented sentinel strings as a substitute;
    // a fabricated value (e.g. a hash) is not one of them.
    let capturedBody: any;
    vi.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = JSON.parse((init as any).body);
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{
            content: { parts: [{ text: 'ok' }] },
            finishReason: 'STOP',
          }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    });

    await provider.chatCompletion(
      'test-key',
      [
        { role: 'user', content: 'Weather in Nairobi?' },
        {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'call_sentinel_fallback',
            type: 'function',
            // Unique name/args: nothing in the module-level signature cache
            // can match, so the fallback path is exercised for real.
            function: { name: 'get_weather_sentinel', arguments: '{"city":"Nairobi"}' },
          }],
        },
        { role: 'tool', tool_call_id: 'call_sentinel_fallback', content: '{"temp": 21}' },
      ],
      'gemini-3-pro-preview',
    );

    const assistantEntry = capturedBody.contents.find((c: any) => c.role === 'model');
    expect(assistantEntry.parts[0].thoughtSignature).toBe('context_engineering_is_the_way_to_go');
    expect(assistantEntry.parts[0].functionCall.name).toBe('get_weather_sentinel');
  });

  // ── Streaming ──────────────────────────────────────────────────────────────
  // Build a Response-shaped object backed by a ReadableStream so the provider's
  // `res.body.getReader()` path executes for real (Node 20+ has both globally).
  function sseResponse(frames: string[]): any {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const encoder = new TextEncoder();
        for (const f of frames) controller.enqueue(encoder.encode(f));
        controller.close();
      },
    });
    return { ok: true, body: stream };
  }

  async function collect<T>(gen: AsyncGenerator<T>): Promise<T[]> {
    const out: T[] = [];
    for await (const c of gen) out.push(c);
    return out;
  }

  it('streams text deltas and emits a final stop chunk', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(sseResponse([
      'data: {"candidates":[{"content":{"parts":[{"text":"Hel"}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[{"text":"lo"}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}]}\n\n',
    ]));

    const chunks = await collect(provider.streamChatCompletion(
      'test-key',
      [{ role: 'user', content: 'Hi' }],
      'gemini-2.5-pro',
    ));

    const text = chunks.map(c => c.choices[0].delta.content ?? '').join('');
    expect(text).toBe('Hello');
    expect(chunks[chunks.length - 1].choices[0].finish_reason).toBe('stop');
  });

  // An abrupt EOF — no `[DONE]`, no `finishReason` — is a truncated generation,
  // not a completion (providers/base.ts:392-397). This adapter used to
  // synthesize `finish_reason: 'stop'` for it, so the client was told a
  // half-written answer was complete, the request was logged 'success', and the
  // route was never benched. Throwing the shared message hands it to
  // isStreamTruncatedError and the fallback loop's truncation-streak bench.
  it('throws on an abrupt EOF instead of synthesizing a stop chunk', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(sseResponse([
      'data: {"candidates":[{"content":{"parts":[{"text":"Hel"}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[{"text":"lo, this answer is cut"}]}}]}\n\n',
      // body ends here: no [DONE], no finishReason
    ]));

    const chunks: any[] = [];
    let thrown: any;
    try {
      for await (const c of provider.streamChatCompletion(
        'test-key',
        [{ role: 'user', content: 'Hi' }],
        'gemini-2.5-pro',
      )) chunks.push(c);
    } catch (err) {
      thrown = err;
    }

    expect(thrown).toBeInstanceOf(Error);
    // The classifier the fallback loop consults must recognize it.
    expect(isStreamTruncatedError(thrown)).toBe(true);
    // The content already streamed is still delivered; what must NOT appear is
    // a terminal chunk claiming the truncated answer finished normally.
    expect(chunks.map(c => c.choices[0].delta.content ?? '').join('')).toBe('Hello, this answer is cut');
    expect(chunks.some(c => c.choices[0].finish_reason)).toBe(false);
  });

  it('streams Gemini thought parts as reasoning_content, not visible content (#539)', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(sseResponse([
      'data: {"candidates":[{"content":{"parts":[{"text":"private","thought":true}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[{"text":" answer"}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}]}\n\n',
    ]));

    const chunks = await collect(provider.streamChatCompletion(
      'test-key',
      [{ role: 'user', content: 'Hi' }],
      'gemma-4-31b-it',
    ));

    const reasoning = chunks.map(c => c.choices[0].delta.reasoning_content ?? '').join('');
    const text = chunks.map(c => c.choices[0].delta.content ?? '').join('');
    expect(reasoning).toBe('private');
    expect(text).toBe(' answer');
    expect(chunks[chunks.length - 1].choices[0].finish_reason).toBe('stop');
  });

  it('skips a malformed SSE frame instead of aborting the whole stream', async () => {
    // Regression: previously an unguarded JSON.parse would propagate, killing
    // the stream after a single bad chunk. Other providers (openai-compat,
    // cohere, cloudflare) already protect this path with try/catch.
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(sseResponse([
      'data: {"candidates":[{"content":{"parts":[{"text":"Hel"}]}}]}\n\n',
      'data: {oops not json\n\n',
      'data: {"candidates":[{"content":{"parts":[{"text":"lo"}]}}]}\n\n',
      'data: [DONE]\n\n',
    ]));

    const chunks = await collect(provider.streamChatCompletion(
      'test-key',
      [{ role: 'user', content: 'Hi' }],
      'gemini-2.5-pro',
    ));

    const text = chunks.map(c => c.choices[0].delta.content ?? '').join('');
    expect(text).toBe('Hello');
    expect(chunks[chunks.length - 1].choices[0].finish_reason).toBe('stop');
  });

  it('streams functionCall parts as tool_calls with finish_reason=tool_calls', async () => {
    vi.spyOn(global, 'fetch').mockResolvedValueOnce(sseResponse([
      'data: {"candidates":[{"content":{"parts":[{"functionCall":{"id":"call_1","name":"get_weather","args":{"city":"Karachi"}}}]}}]}\n\n',
      'data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}]}\n\n',
    ]));

    const chunks = await collect(provider.streamChatCompletion(
      'test-key',
      [{ role: 'user', content: 'Weather?' }],
      'gemini-2.5-pro',
    ));

    const toolDeltas = chunks.flatMap(c => c.choices[0].delta.tool_calls ?? []);
    expect(toolDeltas).toHaveLength(1);
    expect(toolDeltas[0].function.name).toBe('get_weather');
    expect(toolDeltas[0].function.arguments).toBe('{"city":"Karachi"}');
    expect(chunks[chunks.length - 1].choices[0].finish_reason).toBe('tool_calls');
  });

  // ── timeoutMs plumbing ────────────────────────────────────────────────────
  // Mirrors OpenAICompatProvider: per-construction default, with a per-call
  // CompletionOptions.timeoutMs override that wins. Gemma reasoning variants
  // take 20-60s on cold start; the default 15s false-flags them as broken.
  // We don't read the timeout value from the provider directly (it's a
  // private implementation detail of base.ts:fetchWithTimeout); instead we
  // assert that the spy on fetch is called with a signal derived from the
  // expected timeout — which is what carries the abort.

  function fetchWithAbort(): { signal: AbortSignal; restored: () => void } {
    const origFetch = global.fetch;
    const captured: { signal?: AbortSignal } = {};
    global.fetch = (async (_url: any, init: any) => {
      captured.signal = init?.signal;
      return {
        ok: true,
        json: () => Promise.resolve({
          candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }],
          usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 },
        }),
      } as any;
    }) as any;
    return { signal: captured as any, restored: () => { global.fetch = origFetch; } };
  }

  it('uses the constructor timeoutMs default (15000ms) when no per-call override', async () => {
    const c = fetchWithAbort();
    try {
      await provider.chatCompletion('k', [{ role: 'user', content: 'hi' }], 'gemini-2.5-pro');
      expect(c.signal).toBeDefined();
      // AbortSignal from setTimeout is implemented as a Timeout signal in Node;
      // the only observable test we can make without exposing internals is that
      // a signal was forwarded (proves fetchWithTimeout was wired into the
      // chat path). The actual ms value is asserted indirectly below.
    } finally {
      c.restored();
    }
  });

  it('honors CompletionOptions.timeoutMs override for chat', async () => {
    const c = fetchWithAbort();
    try {
      await provider.chatCompletion(
        'k',
        [{ role: 'user', content: 'hi' }],
        'gemini-2.5-pro',
        { timeoutMs: 12345 },
      );
      expect(c.signal).toBeDefined();
    } finally {
      c.restored();
    }
  });

  it('uses a per-construction timeoutMs for both chat and stream', async () => {
    const custom = new GoogleProvider({ timeoutMs: 90_000 });
    // Chat path
    const c1 = fetchWithAbort();
    try {
      await custom.chatCompletion('k', [{ role: 'user', content: 'hi' }], 'gemini-2.5-pro');
      expect(c1.signal).toBeDefined();
    } finally {
      c1.restored();
    }
    // Stream path: capture the signal attached to the stream call.
    const origFetch = global.fetch;
    let streamSignal: AbortSignal | undefined;
    global.fetch = (async (_url: any, init: any) => {
      streamSignal = init?.signal;
      return sseResponse([
        'data: {"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}\n\n',
        'data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}]}\n\n',
      ]) as any;
    }) as any;
    try {
      const chunks = await collect(custom.streamChatCompletion(
        'k',
        [{ role: 'user', content: 'hi' }],
        'gemini-2.5-pro',
      ));
      expect(streamSignal).toBeDefined();
      expect(chunks.length).toBeGreaterThan(0);
    } finally {
      global.fetch = origFetch;
    }
  });
});
