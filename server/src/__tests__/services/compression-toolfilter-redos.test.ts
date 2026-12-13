import { describe, expect, it } from 'vitest';
import type { ChatMessage } from '@freellmapi/shared/types.js';
import '../../services/compression/engines/index.js';
import { getEngine } from '../../services/compression/registry.js';
import { BUILTIN_FILTERS } from '../../services/compression/engines/filter-definitions.js';
import {
  DETECT_WINDOW_CHARS,
  detectionSample,
} from '../../services/compression/engines/toolfilter.js';
import type { EngineOutput } from '../../services/compression/types.js';

const slack = process.env.CI && process.env.COVERAGE !== '1' ? 1 : 3;

function applyToolFilter(content: string, toolName?: string): EngineOutput {
  const engine = getEngine('toolfilter');
  if (!engine) throw new Error('toolfilter engine not registered');
  const messages: ChatMessage[] = toolName
    ? [
        {
          role: 'assistant',
          content: '',
          tool_calls: [{ id: 'c1', type: 'function', function: { name: toolName, arguments: '{}' } }],
        },
        { role: 'tool', content, tool_call_id: 'c1' },
      ]
    : [{ role: 'tool', content }];
  const toolCallOrigins = new Map(
    toolName ? [['c1', { id: 'c1', name: toolName, arguments: '{}', messageIndex: 0 }]] : [],
  );
  return engine.apply({
    messages,
    config: { enabled: true, intensity: 'standard', maxLinesPerResult: 120, maxCharsPerResult: 12_000, disabledFilters: [] },
    context: { mode: 'standard', frozenMessageIndexes: new Set(), toolCallOrigins },
  }) as EngineOutput;
}

function detected(content: string, toolName?: string): string | undefined {
  const applied = applyToolFilter(content, toolName).details?.filtersApplied as Record<string, number>;
  return Object.keys(applied)[0];
}

function detector(id: string): RegExp {
  const rule = BUILTIN_FILTERS.find(candidate => candidate.id === id);
  if (!rule) throw new Error(`missing filter ${id}`);
  return new RegExp(rule.detect.content[0], 'im');
}

describe('toolfilter detection ReDoS guard', () => {
  it('stays fast on bracket-led lines with no closing bracket', () => {
    const content = Array.from({ length: 200_000 }, (_, i) => `{${i}`).join('\n');
    const started = performance.now();
    applyToolFilter(content);
    applyToolFilter(content, 'bash');
    expect(performance.now() - started).toBeLessThan(500 * slack);
  });

  it('stays fast on a long run of newlines', () => {
    const content = `x${'\n'.repeat(1_000_000)}y`;
    const started = performance.now();
    applyToolFilter(content);
    applyToolFilter(content, 'bash');
    expect(performance.now() - started).toBeLessThan(500 * slack);
  });

  it('stays fast on runs of non-newline line terminators', () => {
    const started = performance.now();
    for (const terminator of ['\r', '\u2028', '\u2029']) {
      const content = `x${terminator.repeat(500_000)}y`;
      for (const id of ['json-dump', 'cargo', 'stack-trace', 'search']) {
        expect(detector(id).test(content)).toBe(false);
      }
    }
    expect(performance.now() - started).toBeLessThan(500 * slack);
  });

  it('keeps the rewritten detectors linear on whole inputs', () => {
    const bracketLines = Array.from({ length: 200_000 }, (_, i) => `{${i}`).join('\n');
    const blank = '\n'.repeat(1_000_000);
    const started = performance.now();
    for (const id of ['json-dump', 'cargo', 'stack-trace']) {
      expect(detector(id).test(bracketLines)).toBe(false);
      expect(detector(id).test(blank)).toBe(false);
    }
    expect(performance.now() - started).toBeLessThan(500 * slack);
  });

  it('bounds detection input to a head and tail window', () => {
    const small = 'a\nb\nc';
    expect(detectionSample(small)).toBe(small);
    const big = Array.from({ length: 100_000 }, (_, i) => `line ${i}`).join('\n');
    const sample = detectionSample(big);
    expect(sample.length).toBeLessThanOrEqual(DETECT_WINDOW_CHARS * 2 + 1);
    expect(sample.startsWith('line 0\n')).toBe(true);
    expect(sample.endsWith('line 99999')).toBe(true);
  });

  it('preserves detection for normal tool output', () => {
    const json = JSON.stringify(
      Array.from({ length: 400 }, (_, i) => ({ id: i, name: `item-${i}`, tags: ['a', 'b'] })),
      null,
      2,
    );
    expect(detected(json)).toBe('json-dump');
    expect(detector('json-dump').test(`Result:\n  {"a": 1,\n  "b": 2}  \ndone`)).toBe(true);
    expect(detector('json-dump').test('{"a": 1')).toBe(false);

    const cargo = Array.from({ length: 300 }, () => '   Compiling serde').join('\n');
    expect(detected(`${cargo}\n    Finished dev target`, 'bash')).toBe('cargo');
    expect(detector('cargo').test('\n\n  Checking foo v1')).toBe(true);

    expect(detector('stack-trace').test('Error: boom\n    at main (index.js)')).toBe(true);
    expect(detector('stack-trace').test('\n\n  at Object.run')).toBe(true);
    const traceback = ['Traceback (most recent call last)', ...Array.from({ length: 300 }, () => '  processing step')].join('\n');
    expect(detected(traceback)).toBe('stack-trace');

    expect(detector('search').test('src/app.ts:12:  const x = 1;')).toBe(true);
    expect(detector('search').test('src/app.ts:12:\r\nlib/b.ts:3:')).toBe(true);
  });
});
