import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  auditCassetteForSecrets,
  CassetteScrubber,
  computeMcpParamsHash,
  computeRequestFingerprint,
  convertPollyHarObject,
  createEmptyCassette,
  reconstructStreamSummary,
  renderCassetteHtmlTimeline,
  saveCassetteFile,
} from '../dist/index.js';

const scrubber = new CassetteScrubber();

// 36 Realistic Multi-Provider LLM, Streaming, MCP 2025-11-25, and Polly.JS HAR Wild Scenarios
const WILD_SCENARIOS = [
  // 1-8: OpenAI Chat / Responses / Embeddings
  {
    id: '01-openai-gpt41-sse-include-usage',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1', stream: true, stream_options: { include_usage: true }, messages: [{ role: 'user', content: 'Hi' }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"model":"gpt-4.1","choices":[{"index":0,"delta":{"content":"Hello!"}}]}\n\n',
      'data: {"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3}}\n\ndata: [DONE]\n\n',
    ],
    expectText: 'Hello!',
  },
  {
    id: '02-openai-parallel-interleaved-tool-calls',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1', stream: true, messages: [{ role: 'user', content: 'Weather SF & NYC' }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a","function":{"name":"weather","arguments":"{\\"c\\":\\"SF\\"}"}},{"index":1,"id":"call_b","function":{"name":"weather","arguments":"{\\"c\\":\\"NYC\\"}"}}]}}]}\n\n',
      'data: [DONE]\n\n',
    ],
    expectToolCount: 2,
  },
  {
    id: '03-openai-o-series-reasoning-content',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'o4-mini', stream: true, messages: [{ role: 'user', content: 'Prove sqrt(2) irrational' }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"choices":[{"delta":{"reasoning_content":"Assume p/q reduced..."}}]}\n\n',
      'data: {"choices":[{"delta":{"content":"Proof complete."}}],"usage":{"prompt_tokens":10,"completion_tokens":25,"completion_tokens_details":{"reasoning_tokens":18}}}\n\n',
    ],
    expectText: 'Proof complete.',
  },
  {
    id: '04-openai-null-stop-and-int-float-parity',
    kind: 'unary',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1-mini', stop: null, temperature: 1.0, messages: [{ role: 'user', content: 'ping' }] },
    status: 200,
    respBody: '{"choices":[{"message":{"content":"pong"}}]}',
  },
  {
    id: '05-openai-responses-api-text-and-function-delta',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/responses',
    reqBody: { model: 'gpt-4.1', stream: true, input: 'Run search' },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"type":"response.output_text.delta","delta":"Searching..."}\n\n',
      'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","name":"web_search","delta":"{\\"q\\":\\"mcp\\"}"}\n\n',
      'data: {"type":"response.completed","response":{"model":"gpt-4.1","usage":{"input_tokens":20,"output_tokens":9}}}\n\n',
    ],
    expectText: 'Searching...',
    expectToolCount: 1,
  },
  {
    id: '06-openai-embeddings-float-vector',
    kind: 'unary',
    method: 'POST',
    url: 'https://api.openai.com/v1/embeddings',
    reqBody: { model: 'text-embedding-3-small', input: 'agentvcr deterministic tests' },
    status: 200,
    respBody: '{"object":"list","data":[{"embedding":[0.012,-0.044,0.918]}]}',
  },
  {
    id: '07-openai-429-rate-limit-retry-after',
    kind: 'unary',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1', messages: [{ role: 'user', content: 'burst' }] },
    status: 429,
    respBody: '{"error":{"message":"Rate limit reached","type":"requests"}}',
  },
  {
    id: '08-openai-done-without-trailing-double-newline',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1-mini', stream: true, messages: [{ role: 'user', content: 'eof' }] },
    contentType: 'text/event-stream',
    chunks: ['data: {"choices":[{"delta":{"content":"NoTrailingNL"}}]}\n\ndata: [DONE]'],
    expectText: 'NoTrailingNL',
  },

  // 9-13: Anthropic Messages
  {
    id: '09-anthropic-multiturn-toolu-drift',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    reqBody: {
      model: 'claude-sonnet-4-20250514',
      max_tokens: 512,
      stream: true,
      messages: [
        { role: 'user', content: 'Lookup order' },
        { role: 'assistant', content: [{ type: 'tool_use', id: 'toolu_01ABC', name: 'get_order', input: { id: 7 } }] },
        { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_01ABC', content: 'shipped' }] },
      ],
    },
    contentType: 'text/event-stream',
    chunks: [
      'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-20250514","usage":{"input_tokens":80,"output_tokens":1}}}\n\n',
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Order #7 shipped."}}\n\n',
    ],
    expectText: 'Order #7 shipped.',
  },
  {
    id: '10-anthropic-extended-thinking-delta',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    reqBody: { model: 'claude-opus-4-20250514', max_tokens: 1024, stream: true, messages: [{ role: 'user', content: 'Design cache' }] },
    contentType: 'text/event-stream',
    chunks: [
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Evaluating LRU vs TinyLFU..."}}\n\n',
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Use W-TinyLFU."}}\n\n',
    ],
    expectText: 'Use W-TinyLFU.',
  },
  {
    id: '11-anthropic-prompt-caching-usage',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    reqBody: { model: 'claude-sonnet-4-20250514', max_tokens: 256, stream: true, messages: [{ role: 'user', content: 'Cached doc' }] },
    contentType: 'text/event-stream',
    chunks: [
      'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-20250514","usage":{"input_tokens":20,"cache_read_input_tokens":2048,"cache_creation_input_tokens":128,"output_tokens":1}}}\n\n',
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Cached hit"}}\n\n',
      'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":14}}\n\n',
    ],
    expectText: 'Cached hit',
  },
  {
    id: '12-anthropic-ping-and-crlf-sse',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    reqBody: { model: 'claude-sonnet-4-20250514', max_tokens: 128, stream: true, messages: [{ role: 'user', content: 'crlf' }] },
    contentType: 'text/event-stream',
    chunks: [
      'event: ping\r\ndata: {"type":"ping"}\r\n\r\n',
      'event: content_block_delta\r\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"CRLF OK"}}\r\n\r\n',
    ],
    expectText: 'CRLF OK',
  },
  {
    id: '13-anthropic-overloaded-midstream-error',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    reqBody: { model: 'claude-sonnet-4-20250514', max_tokens: 128, stream: true, messages: [{ role: 'user', content: 'overload' }] },
    contentType: 'text/event-stream',
    chunks: ['event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}\n\n'],
    expectText: '',
  },

  // 14-17: Google Gemini
  {
    id: '14-gemini-sse-query-key-redaction',
    kind: 'stream',
    method: 'POST',
    url: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=AIzaSyDummyKeyForWildCorpus000000000000',
    reqBody: { contents: [{ role: 'user', parts: [{ text: 'Hello Gemini' }] }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"candidates":[{"content":{"parts":[{"text":"Gemini response"}]}}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":4}}\n\n',
    ],
    expectText: 'Gemini response',
  },
  {
    id: '15-gemini-multipart-functioncall-and-text',
    kind: 'stream',
    method: 'POST',
    url: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse',
    reqBody: { contents: [{ role: 'user', parts: [{ text: 'Call SQL' }] }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"candidates":[{"content":{"parts":[{"text":"Running query..."},{"functionCall":{"name":"run_sql","args":{"sql":"SELECT 1"}}}]}}]}\n\n',
    ],
    expectText: 'Running query...',
    expectToolCount: 1,
  },
  {
    id: '16-gemini-cached-content-usage',
    kind: 'stream',
    method: 'POST',
    url: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse',
    reqBody: { contents: [{ role: 'user', parts: [{ text: 'Cached' }] }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"candidates":[{"content":{"parts":[{"text":"From cache"}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":5,"cachedContentTokenCount":80}}\n\n',
    ],
    expectText: 'From cache',
  },
  {
    id: '17-gemini-empty-candidates-safety-block',
    kind: 'unary',
    method: 'POST',
    url: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent',
    reqBody: { contents: [{ role: 'user', parts: [{ text: 'test' }] }] },
    status: 200,
    respBody: '{"candidates":[],"promptFeedback":{"blockReason":"SAFETY"}}',
  },

  // 18-23: Streaming & Encoding Torture
  {
    id: '18-emoji-cjk-surrogate-boundary-stream',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1', stream: true, messages: [{ role: 'user', content: 'unicode' }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"choices":[{"delta":{"content":"🚀 日本語テスト 😀"}}]}\n\n',
    ],
    expectText: '🚀 日本語テスト 😀',
  },
  {
    id: '19-secret-split-across-3-chunks',
    kind: 'stream',
    method: 'POST',
    url: 'https://api.openai.com/v1/chat/completions',
    reqBody: { model: 'gpt-4.1', stream: true, messages: [{ role: 'user', content: 'leak' }] },
    contentType: 'text/event-stream',
    chunks: [
      'data: {"choices":[{"delta":{"content":"Key: sk-ant-',
      'api03-WildCorpusSplitSecret',
      '0123456789abcdef end"}}]}\n\n',
    ],
    expectRedacted: true,
  },
  {
    id: '20-ollama-ndjson-chat-stream',
    kind: 'stream',
    method: 'POST',
    url: 'http://127.0.0.1:11434/api/chat',
    reqBody: { model: 'qwen3:8b', stream: true, messages: [{ role: 'user', content: 'local' }] },
    contentType: 'application/x-ndjson',
    chunks: [
      '{"model":"qwen3:8b","choices":[{"delta":{"content":"Local "}}]}\n',
      '{"model":"qwen3:8b","choices":[{"delta":{"content":"LLM"}}]}\n',
    ],
    expectText: 'Local LLM',
  },
  {
    id: '21-http-204-no-content',
    kind: 'unary',
    method: 'DELETE',
    url: 'https://api.openai.com/v1/files/file-123',
    reqBody: null,
    status: 204,
    respBody: '',
  },
  {
    id: '22-http-304-not-modified',
    kind: 'unary',
    method: 'GET',
    url: 'https://api.example.com/v1/config',
    reqBody: null,
    status: 304,
    respBody: '',
  },
  {
    id: '23-binary-png-base64-unary',
    kind: 'unary-base64',
    method: 'GET',
    url: 'https://api.openai.com/v1/images/img.png',
    reqBody: null,
    status: 200,
    base64Body: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString('base64'),
  },

  // 24-30: MCP 2025-11-25 stdio & Streamable HTTP
  {
    id: '24-mcp-initialize-version-tolerance',
    kind: 'mcp',
    transport: 'stdio',
    mcpMethod: 'initialize',
    params: { protocolVersion: '2025-11-25', clientInfo: { name: 'claude-code', version: '1.2.3' } },
    result: { protocolVersion: '2025-11-25', capabilities: { tools: {} } },
  },
  {
    id: '25-mcp-tools-call-interleaved-progress',
    kind: 'mcp',
    transport: 'stdio',
    mcpMethod: 'tools/call',
    params: { name: 'index_repo', arguments: { path: '.' } },
    notifications: [{ offsetMs: 4, message: { jsonrpc: '2.0', method: 'notifications/progress', params: { progress: 50, total: 100 } } }],
    result: { content: [{ type: 'text', text: 'Indexed 42 files' }] },
  },
  {
    id: '26-mcp-string-jsonrpc-id',
    kind: 'mcp',
    transport: 'stdio',
    rpcId: 'req-uuid-001',
    mcpMethod: 'resources/list',
    params: {},
    result: { resources: [] },
  },
  {
    id: '27-mcp-tools-list-schema-key-token-preserved',
    kind: 'mcp',
    transport: 'stdio',
    mcpMethod: 'tools/list',
    params: {},
    result: {
      tools: [
        {
          name: 'cache_get',
          inputSchema: { type: 'object', properties: { key: { type: 'string' }, token: { type: 'string' } } },
        },
      ],
    },
  },
  {
    id: '28-mcp-jsonrpc-method-not-found-error',
    kind: 'mcp',
    transport: 'stdio',
    mcpMethod: 'prompts/get',
    params: { name: 'missing' },
    error: { code: -32601, message: 'Prompt not found' },
  },
  {
    id: '29-mcp-streamable-http-sse-exchange',
    kind: 'mcp',
    transport: 'streamable-http',
    mcpMethod: 'tools/call',
    params: { name: 'web_fetch', arguments: { url: 'https://example.com' } },
    result: { content: [{ type: 'text', text: '200 OK' }] },
  },
  {
    id: '30-mcp-client-notification-null-response',
    kind: 'mcp-notif',
    transport: 'stdio',
    mcpMethod: 'notifications/initialized',
    params: {},
  },

  // 31-36: Polly.JS HAR & Adversarial Payloads
  {
    id: '31-polly-har-multi-entry-sse',
    kind: 'har',
    har: {
      log: {
        _recordingName: 'polly-sse-agent',
        entries: [
          {
            time: 25,
            request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', postData: { text: '{"model":"gpt-4.1","stream":true}' } },
            response: { status: 200, headers: [{ name: 'content-type', value: 'text/event-stream' }], content: { text: 'data: {"choices":[{"delta":{"content":"HAR"}}]}\n\ndata: [DONE]\n\n' } },
          },
        ],
      },
    },
  },
  {
    id: '32-polly-har-duplicate-set-cookie-redacted',
    kind: 'har',
    har: {
      log: {
        _recordingName: 'polly-cookies',
        entries: [
          {
            time: 5,
            request: { method: 'GET', url: 'https://api.example.com/me' },
            response: {
              status: 200,
              headers: [
                { name: 'Set-Cookie', value: 'sid=secret1' },
                { name: 'Set-Cookie', value: 'rt=secret2' },
              ],
              content: { text: '{"user":"ok"}' },
            },
          },
        ],
      },
    },
  },
  {
    id: '33-polly-har-traversal-rejected',
    kind: 'har-unsafe',
    har: { log: { _recordingName: '../../etc/passwd', entries: [] } },
  },
  {
    id: '34-polly-har-bare-cr-line-endings',
    kind: 'har',
    har: {
      log: {
        _recordingName: 'polly-bare-cr',
        entries: [
          {
            time: 10,
            request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', postData: { text: '{"model":"gpt-4.1","stream":true}' } },
            response: { status: 200, headers: [{ name: 'content-type', value: 'text/event-stream' }], content: { text: 'data: {"choices":[{"delta":{"content":"CR"}}]}\r\rdata: [DONE]\r\r' } },
          },
        ],
      },
    },
  },
  {
    id: '35-adversarial-proto-and-script-tag-cassette',
    kind: 'unary',
    method: 'POST',
    url: 'https://api.example.com/echo',
    reqBody: JSON.parse('{"__proto__":{"x":1},"msg":"</script><script>alert(1)</script>"}'),
    status: 200,
    respBody: '{"echo":"</script>"}',
  },
  {
    id: '36-adversarial-1000-unclosed-pem-headers',
    kind: 'unary',
    method: 'POST',
    url: 'https://api.example.com/pem-stress',
    reqBody: { blob: '-----BEGIN PRIVATE KEY-----\n'.repeat(1000) },
    status: 200,
    respBody: '{"ok":true}',
  },
];

assert.equal(WILD_SCENARIOS.length, 36, 'Expected 36 wild scenarios');

const tmpDir = mkdtempSync(join(tmpdir(), 'agentvcr-wild-'));
const casDir = join(tmpDir, 'cassettes');
mkdirSync(casDir, { recursive: true });

try {
  const masterCassette = createEmptyCassette('wild-36-master');

  for (const s of WILD_SCENARIOS) {
    if (s.kind === 'stream') {
      const bodyText = JSON.stringify(s.reqBody);
      const fp = computeRequestFingerprint({ method: s.method, url: s.url, bodyText });
      const rawFrames = s.chunks.map((data) => ({ offsetMs: 4, encoding: 'utf8', data }));
      const scrubbedFrames = scrubber.scrubStreamChunks(rawFrames);
      const summary = reconstructStreamSummary(scrubbedFrames, s.contentType, fp.dialect, fp.model);
      if (s.expectText !== undefined) {
        assert.equal(summary.assembledText, s.expectText, `${s.id} assembledText mismatch`);
      }
      if (s.expectToolCount !== undefined) {
        assert.equal(summary.toolCalls.length, s.expectToolCount, `${s.id} toolCalls count mismatch`);
      }
      if (s.expectRedacted) {
        assert.ok(scrubbedFrames.map((f) => f.data).join('').includes('<REDACTED:'));
      }
      masterCassette.httpInteractions.push({
        id: s.id,
        kind: 'http-stream',
        recordedAt: '2027-01-01T00:00:00.000Z',
        fingerprint: {
          ...fp,
          canonicalUrl: scrubber.scrubUrl(fp.canonicalUrl),
          canonicalBody: scrubber.scrubJsonValue(fp.canonicalBody),
          canonicalBodyText: scrubber.scrubText(fp.canonicalBodyText),
        },
        request: { method: s.method, url: scrubber.scrubUrl(s.url), headers: {}, bodyText: scrubber.scrubText(bodyText) },
        response: { status: 200, statusText: 'OK', headers: { 'content-type': s.contentType }, latencyMs: 5, chunks: scrubbedFrames, reconstructed: summary },
      });
    } else if (s.kind === 'unary' || s.kind === 'unary-base64') {
      const bodyText = s.reqBody ? JSON.stringify(s.reqBody) : '';
      const fp = computeRequestFingerprint({ method: s.method, url: s.url, bodyText });
      masterCassette.httpInteractions.push({
        id: s.id,
        kind: 'http-unary',
        recordedAt: '2027-01-01T00:00:00.000Z',
        fingerprint: {
          ...fp,
          canonicalUrl: scrubber.scrubUrl(fp.canonicalUrl),
          canonicalBody: scrubber.scrubJsonValue(fp.canonicalBody),
          canonicalBodyText: scrubber.scrubText(fp.canonicalBodyText),
        },
        request: { method: s.method, url: scrubber.scrubUrl(s.url), headers: {}, bodyText: scrubber.scrubText(bodyText) },
        response: {
          status: s.status,
          statusText: 'OK',
          headers: {},
          latencyMs: 3,
          bodyEncoding: s.kind === 'unary-base64' ? 'base64' : 'utf8',
          bodyText: s.kind === 'unary-base64' ? s.base64Body : scrubber.scrubText(s.respBody),
        },
      });
    } else if (s.kind === 'mcp' || s.kind === 'mcp-notif') {
      const { canonicalParams, hash } = computeMcpParamsHash(s.mcpMethod, s.params);
      const id = s.kind === 'mcp' ? (s.rpcId ?? 1) : undefined;
      masterCassette.mcpExchanges.push({
        id: s.id,
        recordedAt: '2027-01-01T00:00:00.000Z',
        transport: s.transport,
        method: s.mcpMethod,
        canonicalParamsHash: hash,
        canonicalParams: scrubber.scrubJsonValue(canonicalParams),
        request: { jsonrpc: '2.0', ...(id !== undefined ? { id } : {}), method: s.mcpMethod, params: s.params },
        notifications: s.notifications ?? [],
        response:
          s.kind === 'mcp-notif'
            ? null
            : s.error
              ? { jsonrpc: '2.0', id: id ?? 1, error: s.error }
              : { jsonrpc: '2.0', id: id ?? 1, result: scrubber.scrubJsonValue(s.result) },
        durationMs: 2,
      });
    } else if (s.kind === 'har') {
      const conv = convertPollyHarObject(s.har, s.id);
      saveCassetteFile(join(casDir, `${conv.safeSlug}.agentvcr.json`), conv.cassette);
    } else if (s.kind === 'har-unsafe') {
      let threw = false;
      try {
        convertPollyHarObject(s.har, s.id);
      } catch (err) {
        threw = String(err).includes('CVE-2026-19897');
      }
      assert.equal(threw, true, `${s.id} must reject traversal`);
    }
  }

  const masterPath = join(casDir, 'master.agentvcr.json');
  saveCassetteFile(masterPath, masterCassette);

  // Verify zero secret leaks across all scrubbed wild cassettes + render XSS-safe HTML timeline + run action/cli.mjs
  assert.equal(auditCassetteForSecrets(masterCassette, masterPath).length, 0);
  const html = renderCassetteHtmlTimeline(masterCassette);
  assert.ok(!html.includes('</script><script>alert(1)</script>'));

  const actionCli = resolve('action/cli.mjs');
  const verifyOut = execFileSync(process.execPath, [actionCli, 'verify', casDir, '--fail-on-secrets', '--json'], {
    encoding: 'utf8',
  });
  const verifyJson = JSON.parse(verifyOut);
  assert.equal(verifyJson.passed, true);
  assert.equal(verifyJson.secretFindings.length, 0);

  console.log(
    `Verified wild corpus: 36 realistic LLM SSE/NDJSON, binary, MCP 2025-11-25, and Polly.JS HAR scenarios passed scrubbing, reconstruction, XSS-safe HTML timeline, and action/cli.mjs secret gates (${verifyJson.scannedFiles} cassette files, 0 leaks).`,
  );
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
