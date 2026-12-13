import { describe, it, expect, vi, afterEach } from 'vitest';
import sharp from 'sharp';
import type { ChatMessage } from '@freellmapi/shared/types.js';
import { MAX_INPUT_PIXELS, normalizeMessageImages } from '../../lib/image-normalize.js';

// Regression: inbound normalization decoded images up to sharp's ~268MP
// default, so small PNG/SVG "image bombs" declaring huge dimensions tied up
// libvips for seconds per image. Over-cap images must ride through untouched
// without a full decode (stats/resize/encode never run).

async function solidPng(width: number, height: number, alpha = false): Promise<string> {
  const buf = await sharp({
    create: {
      width,
      height,
      channels: alpha ? 4 : 3,
      background: alpha ? { r: 255, g: 0, b: 0, alpha: 1 } : { r: 255, g: 0, b: 0 },
    },
  }).png().toBuffer();
  return `data:image/png;base64,${buf.toString('base64')}`;
}

function svgDataUrl(width: number, height: number): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}">`
    + '<filter id="f"><feGaussianBlur stdDeviation="50"/></filter>'
    + '<rect width="100%" height="100%" fill="red" filter="url(#f)"/></svg>';
  return `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`;
}

function userImage(url: string): ChatMessage[] {
  return [{ role: 'user', content: [{ type: 'image_url', image_url: { url } }] } as any];
}

const FORCE = { thresholdBytes: 0 };

function spyDecodes() {
  const proto = (sharp as unknown as { prototype: Record<string, unknown> }).prototype as any;
  return {
    stats: vi.spyOn(proto, 'stats'),
    toBuffer: vi.spyOn(proto, 'toBuffer'),
  };
}

afterEach(() => { vi.restoreAllMocks(); });

describe('inbound image normalization pixel cap', () => {
  it('caps decodes at 16 megapixels', () => {
    expect(MAX_INPUT_PIXELS).toBe(16 * 1024 * 1024);
  });

  it('returns a 10000x10000 PNG unchanged without decoding it', async () => {
    const url = await solidPng(10000, 10000);
    const messages = userImage(url);
    const spies = spyDecodes();

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(0);
    expect((messages[0].content as any[])[0].image_url.url).toBe(url);
    expect(spies.stats).not.toHaveBeenCalled();
    expect(spies.toBuffer).not.toHaveBeenCalled();
  });

  it('skips the alpha stats() decode for an over-cap RGBA PNG', async () => {
    const url = await solidPng(5000, 5000, true);
    const messages = userImage(url);
    const spies = spyDecodes();

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(0);
    expect((messages[0].content as any[])[0].image_url.url).toBe(url);
    expect(spies.stats).not.toHaveBeenCalled();
    expect(spies.toBuffer).not.toHaveBeenCalled();
  });

  it('does not rasterize a tiny SVG that declares huge dimensions', async () => {
    const url = svgDataUrl(16383, 16383);
    const messages = userImage(url);
    const spies = spyDecodes();

    const started = Date.now();
    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(0);
    expect((messages[0].content as any[])[0].image_url.url).toBe(url);
    expect(spies.stats).not.toHaveBeenCalled();
    expect(spies.toBuffer).not.toHaveBeenCalled();
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it('leaves an image just over the cap untouched', async () => {
    const url = await solidPng(4097, 4097);
    const messages = userImage(url);

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(0);
    expect((messages[0].content as any[])[0].image_url.url).toBe(url);
  });

  it('still downscales an image exactly at the cap', async () => {
    const messages = userImage(await solidPng(4096, 4096));

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(1);
    const out = (messages[0].content as any[])[0].image_url.url as string;
    const meta = await sharp(Buffer.from(out.split(',')[1]!, 'base64')).metadata();
    expect(meta.width).toBe(2048);
    expect(meta.height).toBe(2048);
  });

  it('still downscales a normal 3000x2000 screenshot', async () => {
    const messages = userImage(await solidPng(3000, 2000, true));

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(1);
    const out = (messages[0].content as any[])[0].image_url.url as string;
    expect(out.startsWith('data:image/jpeg;base64,')).toBe(true);
    const meta = await sharp(Buffer.from(out.split(',')[1]!, 'base64')).metadata();
    expect(meta.width).toBe(2048);
    expect(meta.height).toBeLessThanOrEqual(2048);
  });

  it('normalizes in-cap images alongside an over-cap one in the same request', async () => {
    const bomb = await solidPng(10000, 10000);
    const messages: ChatMessage[] = [{
      role: 'user',
      content: [
        { type: 'image_url', image_url: { url: bomb } },
        { type: 'image_url', image_url: { url: await solidPng(3000, 2000) } },
      ],
    } as any];

    const summary = await normalizeMessageImages(messages, FORCE);

    expect(summary.normalized).toBe(1);
    const blocks = messages[0].content as any[];
    expect(blocks[0].image_url.url).toBe(bomb);
    expect(blocks[1].image_url.url.startsWith('data:image/jpeg;base64,')).toBe(true);
  });
});
