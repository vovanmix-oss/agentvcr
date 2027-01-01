import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CassetteScrubber,
  computeRequestFingerprint,
  convertPollyHarObject,
  explainClosestMatchDrift,
  reconstructStreamSummary,
  resolveSafeCassettePath,
  sanitizeRecordingSlug,
} from '../src/index.js';

describe('agentvcr core primitives', () => {
  it('alpha-renames multi-turn ephemeral tool_call IDs and ignores volatile metadata', () => {
    const turn2RunA = computeRequestFingerprint({
      method: 'POST',
      url: 'https://api.openai.com/v1/chat/completions?api_key=secretA',
      headers: { 'x-request-id': 'req-111', authorization: 'Bearer ' + ['sk','proj','111111111111111111111111'].join('-') },
      bodyText: JSON.stringify({
        model: 'gpt-4.1',
        stream: true,
        metadata: { trace_id: 'trace-aaa' },
        messages: [
          { role: 'user', content: 'Weather in SF?' },
          {
            role: 'assistant',
            tool_calls: [{ id: 'call_live_FIRST99', type: 'function', function: { name: 'get_weather', arguments: '{"city":"SF"}' } }],
          },
          { role: 'tool', tool_call_id: 'call_live_FIRST99', content: '68F sunny' },
        ],
      }),
    });

    const turn2RunB = computeRequestFingerprint({
      method: 'POST',
      url: 'https://api.openai.com/v1/chat/completions?api_key=secretB',
      headers: { 'x-request-id': 'req-222', authorization: 'Bearer ' + ['sk','proj','222222222222222222222222'].join('-') },
      bodyText: JSON.stringify({
        stream: true,
        model: 'gpt-4.1',
        metadata: { trace_id: 'trace-bbb' },
        messages: [
          { role: 'user', content: 'Weather in SF?' },
          {
            role: 'assistant',
            tool_calls: [{ id: 'call_replay_DIFF77', type: 'function', function: { name: 'get_weather', arguments: '{"city":"SF"}' } }],
          },
          { role: 'tool', tool_call_id: 'call_replay_DIFF77', content: '68F sunny' },
        ],
      }),
    });

    expect(turn2RunA.hash).toBe(turn2RunB.hash);
    expect(turn2RunA.dialect).toBe('openai-chat');
    expect(turn2RunA.isStreamingRequest).toBe(true);
  });

  it('scrubs secrets split directly across SSE chunk boundaries without losing stream framing', () => {
    const scrubber = new CassetteScrubber();
    const chunks = [
      { offsetMs: 12, encoding: 'utf8' as const, data: 'data: {"text":"Token is ' + ['sk','ant','api03','ABCDEF'].join('-') },
      { offsetMs: 8, encoding: 'utf8' as const, data: 'GHIJKLMNOPQRSTUVWXYZ1234"}\n\n' },
    ];
    const scrubbed = scrubber.scrubStreamChunks(chunks);
    expect(scrubbed).toHaveLength(2);
    const joined = scrubbed.map((c) => c.data).join('');
    expect(joined).not.toContain('sk-ant-api03-');
    expect(joined).toContain('<REDACTED:ANTHROPIC_KEY>');
  });

  it('reconstructs Anthropic Messages streaming text_delta and input_json_delta tool calls', () => {
    const frames = [
      {
        offsetMs: 15,
        encoding: 'utf8' as const,
        data: 'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4","usage":{"input_tokens":100,"cache_read_input_tokens":400,"output_tokens":1}}}\n\n',
      },
      {
        offsetMs: 5,
        encoding: 'utf8' as const,
        data: 'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n',
      },
      {
        offsetMs: 7,
        encoding: 'utf8' as const,
        data: 'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Checking DB..."}}\n\n',
      },
      {
        offsetMs: 6,
        encoding: 'utf8' as const,
        data: 'event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01","name":"lookup_user"}}\n\n',
      },
      {
        offsetMs: 4,
        encoding: 'utf8' as const,
        data: 'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"id\\":42}"}}\n\n',
      },
      {
        offsetMs: 3,
        encoding: 'utf8' as const,
        data: 'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":38}}\n\n',
      },
    ];

    const summary = reconstructStreamSummary(
      frames,
      'text/event-stream',
      'anthropic-messages',
      null,
    );
    expect(summary.provider).toBe('anthropic');
    expect(summary.model).toBe('claude-sonnet-4');
    expect(summary.assembledText).toBe('Checking DB...');
    expect(summary.toolCalls).toEqual([{ id: 'toolu_01', name: 'lookup_user', argumentsJson: '{"id":42}' }]);
    expect(summary.usage?.inputTokens).toBe(500);
    expect(summary.usage?.cachedInputTokens).toBe(400);
    expect(summary.usage?.outputTokens).toBe(38);
  });

  it('blocks CVE-2026-19897 directory traversal in recording names and HAR imports', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'agentvcr-sec-'));
    try {
      expect(() => sanitizeRecordingSlug('../../etc/passwd')).toThrow(/CVE-2026-19897/);
      expect(() => resolveSafeCassettePath('../escape.agentvcr.json', tmp)).toThrow(/CVE-2026-19897/);
      expect(() =>
        convertPollyHarObject(
          { log: { _recordingName: '../../../tmp/evil', entries: [] } },
          'fallback',
        ),
      ).toThrow(/CVE-2026-19897/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('produces pinpoint JSON field drift diagnostics on cache miss', () => {
    const recordedFp = computeRequestFingerprint({
      method: 'POST',
      url: 'https://api.openai.com/v1/chat/completions',
      bodyText: JSON.stringify({
        model: 'gpt-4.1',
        messages: [{ role: 'user', content: 'Summarize Q3 earnings' }],
      }),
    });
    const liveFp = computeRequestFingerprint({
      method: 'POST',
      url: 'https://api.openai.com/v1/chat/completions',
      bodyText: JSON.stringify({
        model: 'gpt-4.1',
        messages: [{ role: 'user', content: 'Summarize Q4 earnings' }],
      }),
    });

    const diag = explainClosestMatchDrift(liveFp, [
      {
        id: 'http_001',
        kind: 'http-unary',
        recordedAt: '2026-12-31T00:00:00Z',
        fingerprint: recordedFp,
        request: {
          method: 'POST',
          url: 'https://api.openai.com/v1/chat/completions',
          headers: {},
          bodyText: '',
        },
        response: { status: 200, statusText: 'OK', headers: {}, latencyMs: 10, bodyText: '{}' },
      },
    ]);

    expect(diag).not.toBeNull();
    expect(diag!.differences.some((d) => d.includes('body.messages[0].content'))).toBe(true);
  });
});
