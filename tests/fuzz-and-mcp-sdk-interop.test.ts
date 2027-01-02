import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { PassThrough } from 'node:stream';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { AGENTVCR_VERSION, runCli } from '../src/cli.js';
import { runMcpStdioReplayServer } from '../src/mcp-vcr.js';
import {
  AgentVcrProxyServer,
  AgentVcrSession,
  auditCassetteForSecrets,
  CassetteScrubber,
  canonicalizeUrl,
  compareCassettes,
  computeMcpParamsHash,
  computeReplayDelayMs,
  computeRequestFingerprint,
  convertPollyHarObject,
  createEmptyCassette,
  createReplayedWebStream,
  createVcrSuite,
  detectLlmDialect,
  explainClosestMatchDrift,
  extractModelAndStreamFlag,
  formatCassetteComparisonMarkdown,
  formatDriftErrorMessage,
  loadCassetteFile,
  McpStdioVcr,
  McpStreamableHttpVcr,
  migratePollyDirectory,
  migratePollyHarFile,
  reconstructStreamSummary,
  renderCassetteHtmlTimeline,
  resolveDefaultVcrMode,
  resolveSafeCassettePath,
  saveCassetteFile,
  teeAndCaptureWebStream,
  isStreamingContentType,
  parseSseEventsFromText,
  verifyCassetteDirectory,
  withVcr,
} from '../src/index.js';

function captureIo(fn: () => Promise<number>): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stderr.write;

  return fn()
    .finally(() => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
    })
    .then((code) => ({ code, stdout, stderr }));
}

describe('agentvcr — L3 @modelcontextprotocol/sdk interop, TS<->Python SHA-256 differential fuzzing & 26-bug regression suite', () => {
  it('differentially fuzzes TS vs Python computeRequestFingerprint across 100 generated requests (nulls, 1.0 floats, tool IDs, URL query encoding)', () => {
    const queryKeyArb = fc.constantFrom('a', 'A', 'z', 'Z', 'q', 'filter', 'api_key', 'page_token');
    const queryValArb = fc.constantFrom('hello world', 'a(b)!*\'~', '100%', 'αβγ', '', '42');
    const jsonBodyArb = fc.record({
      model: fc.constantFrom('gpt-4.1', 'claude-sonnet-4', 'gemini-2.5-pro'),
      stream: fc.boolean(),
      stop: fc.constantFrom(null, 'END'),
      temperature: fc.constantFrom(0, 1.0, 0.75, 2.0),
      metadata: fc.record({ trace_id: fc.string({ maxLength: 10 }), keep: fc.string({ maxLength: 10 }) }),
      messages: fc.array(
        fc.record({
          role: fc.constantFrom('user', 'assistant', 'tool'),
          content: fc.oneof(fc.string({ maxLength: 20 }), fc.constant(null)),
          tool_call_id: fc.option(fc.constantFrom('call_abc1', 'toolu_xyz2'), { nil: undefined }),
        }),
        { minLength: 1, maxLength: 4 },
      ),
    });

    const cases: Array<{ method: string; url: string; bodyText: string; scope: 'full' | 'pathname-and-query' | 'pathname-only' }> = [];
    const samplePaths = [
      'https://API.Example.com/v1/chat/completions',
      'https://api.anthropic.com/v1/messages',
      'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent',
      'https://api.openai.com/v1/responses',
    ];

    fc.sample(
      fc.record({
        method: fc.constantFrom('POST', 'GET'),
        baseUrl: fc.constantFrom(...samplePaths),
        qPairs: fc.array(fc.tuple(queryKeyArb, queryValArb), { maxLength: 4 }),
        body: jsonBodyArb,
        scope: fc.constantFrom<'full' | 'pathname-and-query' | 'pathname-only'>(
          'full',
          'pathname-and-query',
          'pathname-only',
        ),
      }),
      100,
    ).forEach((item) => {
      const qs =
        item.qPairs.length > 0
          ? '?' + item.qPairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
          : '';
      cases.push({
        method: item.method,
        url: `${item.baseUrl}${qs}`,
        bodyText: JSON.stringify(item.body),
        scope: item.scope,
      });
    });

    const pyScript = `
import json, sys
from agentvcr import compute_request_fingerprint
items = json.loads(sys.stdin.read())
out = []
for it in items:
    fp = compute_request_fingerprint(
        method=it["method"],
        url=it["url"],
        body_text=it["bodyText"],
        url_match_scope=it["scope"],
    )
    out.append({"hash": fp["hash"], "canonicalUrl": fp["canonicalUrl"], "dialect": fp["dialect"]})
sys.stdout.write(json.dumps(out))
`;
    const pyOutRaw = execFileSync('python3', ['-c', pyScript], {
      input: JSON.stringify(cases),
      env: { ...process.env, PYTHONPATH: resolve('python') },
      encoding: 'utf8',
    });
    const pyResults = JSON.parse(pyOutRaw) as Array<{ hash: string; canonicalUrl: string; dialect: string }>;

    cases.forEach((c, idx) => {
      const tsFp = computeRequestFingerprint(
        { method: c.method, url: c.url, bodyText: c.bodyText },
        { urlMatchScope: c.scope },
      );
      const pyFp = pyResults[idx]!;
      expect(tsFp.canonicalUrl).toBe(pyFp.canonicalUrl);
      expect(tsFp.dialect).toBe(pyFp.dialect);
      expect(tsFp.hash).toBe(pyFp.hash);
    });
  });

  it('fuzzes split-chunk secret scrubbing for completeness, idempotence, and zero lone UTF-16 surrogates (100 runs)', () => {
    const scrubber = new CassetteScrubber();
    const secretPool = [
      'sk-ant-' + 'api03-ABCDEFGHIJKLMNOPQRSTUVWX',
      'sk-proj-' + '0123456789abcdefghijklmnop',
      'ghp_' + '0123456789abcdefghijklmnopqrstuv',
      'AKIA' + 'IOSFODNN7EXAMPLE',
      'sk_live_' + '0123456789abcdefghijklmn',
      'xoxb-' + '1234567890-1234567890-abcdef',
      '-----BEGIN PRIVATE KEY-----\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCAT8=\n-----END PRIVATE KEY-----',
    ];

    fc.assert(
      fc.property(
        fc.constantFrom(...secretPool),
        fc.integer({ min: 1, max: 35 }),
        fc.string({ maxLength: 16 }),
        (secret, splitAt, suffix) => {
          const cut = Math.min(secret.length - 1, Math.max(1, splitAt));
          const fullPayload = `data: {"msg":"😀 ${secret} 🚀 ${suffix}"}\n\n`;
          const idx1 = Math.min(fullPayload.length - 2, 18 + cut);
          const chunks = [
            { offsetMs: 5, encoding: 'utf8' as const, data: fullPayload.slice(0, idx1) },
            { offsetMs: 5, encoding: 'utf8' as const, data: fullPayload.slice(idx1) },
          ];

          const scrubbed = scrubber.scrubStreamChunks(chunks);
          const joined = scrubbed.map((c) => c.data).join('');
          expect(joined).toContain('<REDACTED:');
          expect(scrubber.scrubText(joined)).toBe(joined);

          // Verify no chunk ends with an unpaired high surrogate or starts with an unpaired low surrogate
          for (const frame of scrubbed) {
            for (let i = 0; i < frame.data.length; i++) {
              const code = frame.data.charCodeAt(i);
              if (code >= 0xd800 && code <= 0xdbff) {
                const next = frame.data.charCodeAt(i + 1);
                expect(next >= 0xdc00 && next <= 0xdfff).toBe(true);
                i++;
              } else {
                expect(code >= 0xdc00 && code <= 0xdfff).toBe(false);
              }
            }
          }
        },
      ),
      { numRuns: 100 },
    );

    // Linear O(N) PEM unclosed-header benchmark guard (N=1000 must complete in <100ms)
    const adversarialPem = '-----BEGIN PRIVATE KEY-----\n'.repeat(1000) + 'tail';
    const t0 = performance.now();
    expect(scrubber.scrubText(adversarialPem)).toBe(adversarialPem);
    expect(performance.now() - t0).toBeLessThan(100);
  });

  it('interoperates live with official @modelcontextprotocol/sdk StdioClientTransport & StreamableHTTPClientTransport', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'agentvcr-mcp-sdk-'));
    try {
      // 1. Write a minimal stdio MCP 2025-11-25 server writing >70KB to stderr, emitting progress notification, and exposing schema keys named "key" and "token"
      const serverScript = join(tmp, 'mcp-stdio-srv.mjs');
      writeFileSync(
        serverScript,
        `import { createInterface } from 'node:readline';
process.stderr.write('S'.repeat(75000) + '\\n');
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: 'demo-mcp', version: '1.0.0' },
      },
    }) + '\\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [{
          name: 'kv_lookup',
          description: 'Look up by key',
          inputSchema: {
            type: 'object',
            properties: {
              key: { type: 'string', description: 'Lookup key' },
              token: { type: 'string', description: 'Pagination cursor token' },
            },
            required: ['key'],
          },
        }],
      },
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      method: 'notifications/message',
      params: { level: 'info', data: 'fetching key' },
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { content: [{ type: 'text', text: 'val=' + msg.params.arguments.key }] },
    }) + '\\n');
  }
});
`,
        'utf8',
      );

      const stdioCas = join(tmp, 'stdio.agentvcr.json');
      const notifs: unknown[] = [];
      const stdioVcr = new McpStdioVcr({
        cassettePath: stdioCas,
        mode: 'record',
        command: process.execPath,
        args: [serverScript],
        onNotification: (m) => notifs.push(m),
      });
      await stdioVcr.start();
      await stdioVcr.request('initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'recorder', version: '0.1.0' },
      });
      await stdioVcr.notify('notifications/initialized', {});
      // Also verify numeric id: 1 vs string id: "1" concurrency doesn't collide
      const [listNum, listStr] = await Promise.all([
        stdioVcr.request('tools/list', {}, 1),
        stdioVcr.request('tools/list', {}, '1'),
      ]);
      expect(listNum.id).toBe(1);
      expect(listStr.id).toBe('1');
      // Verify inputSchema.properties.key and .token objects were NOT clobbered to "<REDACTED>"!
      const toolSchema = (listNum.result as { tools: Array<{ inputSchema: { properties: Record<string, unknown> } }> })
        .tools[0]!.inputSchema.properties;
      expect(toolSchema['key']).toEqual({ type: 'string', description: 'Lookup key' });
      expect(toolSchema['token']).toEqual({ type: 'string', description: 'Pagination cursor token' });

      await stdioVcr.request('tools/call', { name: 'kv_lookup', arguments: { key: 'alpha' } });
      await stdioVcr.stop();
      expect(notifs).toHaveLength(1);

      // Delete the upstream server script and connect official @modelcontextprotocol/sdk Client via StdioClientTransport to `dist/cli.js mcp-replay`!
      rmSync(serverScript);
      const stdioTransport = new StdioClientTransport({
        command: process.execPath,
        args: [resolve('dist/cli.js'), 'mcp-replay', '--cassette', stdioCas],
      });
      const sdkStdioClient = new Client({ name: 'mcp-sdk-client', version: '9.9.9' });
      await sdkStdioClient.connect(stdioTransport);
      const sdkTools = await sdkStdioClient.listTools();
      expect(sdkTools.tools[0]?.name).toBe('kv_lookup');
      const sdkCall = await sdkStdioClient.callTool({ name: 'kv_lookup', arguments: { key: 'alpha' } });
      expect(JSON.stringify(sdkCall)).toContain('val=alpha');
      await sdkStdioClient.close();

      // 2. Verify ENOENT spawn error rejects cleanly without crashing Node
      const badMcp = new McpStdioVcr({
        cassettePath: join(tmp, 'missing.agentvcr.json'),
        mode: 'record',
        command: '/nonexistent-binary-agentvcr-xyz',
      });
      await expect(badMcp.start()).rejects.toThrow();

      // 3. Connect official @modelcontextprotocol/sdk StreamableHTTPClientTransport against live McpStreamableHttpVcr (record -> upstream SSE -> offline replay + HTTP 400 parse error check)
      const upstreamMcpHttp = http.createServer(async (req, res) => {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(Buffer.from(c));
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (msg.id === undefined) {
          res.writeHead(202).end();
          return;
        }
        if (msg.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'live-sid-1' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                protocolVersion: '2025-11-25',
                capabilities: { tools: {} },
                serverInfo: { name: 'http-mcp', version: '1.0.0' },
              },
            }),
          );
          return;
        }
        // Return SSE stream with comment, notification, response, and [DONE]
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Mcp-Session-Id': 'live-sid-1' });
        res.write(': keepalive\n\n');
        res.write(
          `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'sse-notif' } })}\n\n`,
        );
        res.write(
          `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'http_tool', inputSchema: { type: 'object' } }] } })}\n\n`,
        );
        res.end('data: [DONE]\n\n');
      });
      await new Promise<void>((r) => upstreamMcpHttp.listen(0, '127.0.0.1', () => r()));
      const upPort = (upstreamMcpHttp.address() as AddressInfo).port;

      const httpCas = join(tmp, 'mcp-http.agentvcr.json');
      const recHttpVcr = new McpStreamableHttpVcr({
        cassettePath: httpCas,
        mode: 'record',
        upstreamMcpUrl: `http://127.0.0.1:${upPort}/mcp`,
      });
      const recEndpoint = await recHttpVcr.start();
      const recClient = new Client({ name: 'sdk-http-rec', version: '1.0.0' });
      const recTransport = new StreamableHTTPClientTransport(new URL(recEndpoint.mcpEndpointUrl));
      await recClient.connect(recTransport);
      const recTools = await recClient.listTools();
      expect(recTools.tools[0]?.name).toBe('http_tool');
      await recClient.close();
      await recHttpVcr.stop();
      await new Promise<void>((r) => upstreamMcpHttp.close(() => r()));

      // Replay offline via McpStreamableHttpVcr + test malformed JSON 400/-32700, GET, DELETE, 405, and 502 miss
      const repHttpVcr = new McpStreamableHttpVcr({
        cassettePath: httpCas,
        mode: 'replay',
        streamSseResponses: true,
      });
      const repEndpoint = await repHttpVcr.start();

      const badJsonRes = await fetch(repEndpoint.mcpEndpointUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{invalid-json',
      });
      expect(badJsonRes.status).toBe(400);
      expect(((await badJsonRes.json()) as { error: { code: number } }).error.code).toBe(-32700);

      expect((await fetch(repEndpoint.mcpEndpointUrl, { method: 'GET' })).status).toBe(200);
      expect((await fetch(repEndpoint.mcpEndpointUrl, { method: 'PUT' })).status).toBe(405);
      expect(
        (
          await fetch(repEndpoint.mcpEndpointUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'unknown/method', params: {} }),
          })
        ).status,
      ).toBe(502);

      const repClient = new Client({ name: 'sdk-http-replay', version: '2.0.0' });
      const repTransport = new StreamableHTTPClientTransport(new URL(repEndpoint.mcpEndpointUrl));
      await repClient.connect(repTransport);
      const repTools = await repClient.listTools();
      expect(repTools.tools[0]?.name).toBe('http_tool');
      await repTransport.terminateSession();
      await repClient.close();
      await repHttpVcr.stop();
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('verifies symlink containment, 204/304 null-body responses, IPv6 node:http, concurrent stream IDs, binary streams, secret audits, diff/HTML, migrator, and CLI flags', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'agentvcr-full-cov-'));
    try {
      const rootDir = join(tmp, 'cassettes');
      const outsideDir = join(tmp, 'outside');
      mkdirSync(rootDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });
      const outsideFile = join(outsideDir, 'secret.agentvcr.json');
      writeFileSync(outsideFile, '{}', 'utf8');

      // P0 #1: Directory symlink escape (both relative and absolute) + file-level symlink escape + valid "..foo.agentvcr.json"
      symlinkSync(outsideDir, join(rootDir, 'dir-link'));
      symlinkSync(outsideFile, join(rootDir, 'file-link.agentvcr.json'));
      symlinkSync(join(outsideDir, 'dangling.json'), join(rootDir, 'dangling.agentvcr.json'));

      expect(() => resolveSafeCassettePath('dir-link/evil.agentvcr.json', rootDir)).toThrow(/CVE-2026-19897/);
      expect(() => resolveSafeCassettePath(join(rootDir, 'dir-link', 'evil.agentvcr.json'), rootDir)).toThrow(
        /CVE-2026-19897/,
      );
      expect(() => resolveSafeCassettePath('file-link.agentvcr.json', rootDir)).toThrow(/CVE-2026-19897/);
      expect(() => resolveSafeCassettePath('dangling.agentvcr.json', rootDir)).toThrow(/CVE-2026-19897/);
      expect(resolveSafeCassettePath('..valid-prefix.agentvcr.json', rootDir)).toContain('..valid-prefix.agentvcr.json');

      // P1 #8: __proto__ prototype safety across canonicalizer & scrubber
      const protoFp = computeRequestFingerprint(
        {
          method: 'POST',
          url: '/v1/responses?z=1&A=2',
          headers: { 'X-Custom': 'val' },
          bodyText: '{"__proto__":{"polluted":true},"nested":{"id":"keep-nested-id"},"metadata":{"trace_id":"strip-me"}}',
        },
        { matchHeaders: ['x-custom'], ignoreJsonPaths: ['metadata.trace_id'] },
      );
      expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
      expect(Object.hasOwn(protoFp.canonicalBody as object, '__proto__')).toBe(true);
      expect((protoFp.canonicalBody as { nested: { id: string } }).nested.id).toBe('keep-nested-id');

      // Circular JSON scrubbing safety
      const scrubber = new CassetteScrubber({ redactHeaders: ['x-secret-hdr'] });
      const circ: Record<string, unknown> = { a: 'ok', 'x-secret-hdr': 'my-secret' };
      circ['self'] = circ;
      const scrubbedCirc = scrubber.scrubJsonValue(circ);
      expect(scrubbedCirc['x-secret-hdr']).toBe('<REDACTED>');
      expect(scrubbedCirc['self']).toBe('[Circular]');

      // Start local IPv6/IPv4 server returning 204, binary PNG, NDJSON stream, and OpenAI Responses / Gemini SSE
      const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8]);
      const srv = http.createServer(async (req, res) => {
        if (req.url === '/no-content') {
          res.writeHead(204).end();
          return;
        }
        if (req.url === '/binary.png') {
          res.writeHead(200, { 'Content-Type': 'image/png', 'Set-Cookie': ['a=1', 'b=2'] });
          res.end(pngBytes);
          return;
        }
        if (req.url?.startsWith('/ndjson')) {
          res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
          res.write('{"model":"gpt-4.1","choices":[{"delta":{"content":"Part1 ","reasoning_content":"Think1"}}]}\n');
          await new Promise((r) => setTimeout(r, 15));
          res.end(
            '{"choices":[{"delta":{"content":"Part2","tool_calls":[{"index":0,"id":"call_1","function":{"name":"fn","arguments":"{}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":2}}}\n',
          );
          return;
        }
        if (req.url === '/v1/responses') {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.write('data: {"type":"response.output_text.delta","delta":"RespText"}\n\n');
          res.write('data: {"type":"response.function_call_arguments.delta","item_id":"fc1","name":"toolA","delta":"{\\"x\\":1}"}\n\n');
          res.end('data: {"type":"response.completed","response":{"model":"gpt-4.1","usage":{"input_tokens":12,"output_tokens":6}}}\n\n');
          return;
        }
        if (req.url?.includes(':streamGenerateContent')) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.end(
            'data: {"candidates":[{"content":{"parts":[{"text":"GemHi"},{"functionCall":{"name":"gemTool","args":{"k":"v"}}}]}}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":4,"cachedContentTokenCount":3}}\n\n',
          );
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
      });
      await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
      const port = (srv.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;

      // Record concurrent streams, 204, binary, Request object, URLSearchParams, Blob, node:http.get
      const suite = createVcrSuite({ cassettesRootDir: rootDir, mode: 'record' });
      await suite.run('http-edge-suite', async (session) => {
        const [s1, s2] = await Promise.all([
          fetch(`${base}/ndjson?idx=1`),
          fetch(`${base}/v1/responses`, { method: 'POST', body: new URLSearchParams({ a: '1' }) }),
        ]);
        expect(await s1.text()).toContain('Part1');
        expect(await s2.text()).toContain('RespText');

        const r204 = await fetch(new Request(`${base}/no-content`, { method: 'DELETE' }));
        expect(r204.status).toBe(204);

        const rPng = await fetch(`${base}/binary.png`);
        expect(Buffer.from(await rPng.arrayBuffer()).equals(pngBytes)).toBe(true);

        const rGem = await fetch(
          `${base}/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse`,
          { method: 'POST', body: new Blob(['{"contents":[]}']) },
        );
        expect(await rGem.text()).toContain('GemHi');

        const viaHttpGet = await new Promise<string>((resP, rejP) => {
          http.get(`${base}/ok`, (res) => {
            const bufs: Buffer[] = [];
            res.on('data', (c) => bufs.push(Buffer.from(c)));
            res.on('end', () => resP(Buffer.concat(bufs).toString('utf8')));
          }).on('error', rejP);
        });
        expect(viaHttpGet).toContain('"ok":true');
        expect(session.stats.totalRecorded).toBe(6);
      });

      // Verify IPv6 literal formatting in node:http.request hook during passthrough/replay miss
      const ipv6Cas = join(rootDir, 'ipv6.agentvcr.json');
      const ipv6Sess = new AgentVcrSession({ cassettePath: ipv6Cas, mode: 'replay', interceptFetch: false }).start();
      try {
        await expect(
          new Promise((resP, rejP) => {
            const req = http.request({ hostname: '::1', port: 65530, path: '/v1', method: 'GET' }, resP);
            req.setHeader('x-test', ['1', '2']);
            expect(req.getHeader('x-test')).toBe('1, 2');
            req.removeHeader('x-test');
            req.on('error', rejP);
            req.end();
          }),
        ).rejects.toThrow(/\[::1\]:65530\/v1/);
      } finally {
        await ipv6Sess.stop();
      }

      // Proxy server record & offline replay
      const proxyCas = join(rootDir, 'proxy.agentvcr.json');
      const proxyRec = new AgentVcrProxyServer({
        targetOrigin: base,
        cassettePath: proxyCas,
        mode: 'record',
      });
      const pInfo = await proxyRec.start();
      expect((await fetch(`${pInfo.baseUrl}/no-content`, { method: 'DELETE' })).status).toBe(204);
      await proxyRec.stop();

      // Shut down upstream server and replay everything offline (204, binary PNG, streams, strictUnusedEntries)
      await new Promise<void>((r) => srv.close(() => r()));

      const edgeCasPath = join(rootDir, 'http-edge-suite.agentvcr.json');
      const loadedEdge = loadCassetteFile(edgeCasPath);
      const ids = loadedEdge.httpInteractions.map((h) => h.id);
      expect(new Set(ids).size).toBe(ids.length); // No duplicate http_001 on concurrent streams!

      await withVcr({ cassettePath: edgeCasPath, mode: 'replay' }, async () => {
        const r204 = await fetch(`${base}/no-content`, { method: 'DELETE' });
        expect(r204.status).toBe(204);
        const rPng = await fetch(`${base}/binary.png`);
        expect(Buffer.from(await rPng.arrayBuffer()).equals(pngBytes)).toBe(true);
      });

      // strictUnusedEntries throws when not all entries were consumed
      const unusedSess = new AgentVcrSession({
        cassettePath: edgeCasPath,
        mode: 'replay',
        strictUnusedEntries: true,
      }).start();
      await fetch(`${base}/no-content`, { method: 'DELETE' });
      await expect(unusedSess.stop()).rejects.toThrow(/strictUnusedEntries/);

      // Paced web stream replay + mid-stream AbortController abort + binary teeAndCaptureWebStream
      expect(computeReplayDelayMs(100, 'instant')).toBe(0);
      expect(computeReplayDelayMs(100, 'realtime')).toBe(100);
      expect(computeReplayDelayMs(100, { speedup: 10 })).toBe(10);

      const abortCtrl = new AbortController();
      const pacedStream = createReplayedWebStream(
        [{ offsetMs: 200, encoding: 'utf8', data: 'chunk' }],
        'realtime',
        abortCtrl.signal,
      );
      const reader = pacedStream.getReader();
      setTimeout(() => abortCtrl.abort(new Error('cancelled')), 10);
      await expect(reader.read()).rejects.toThrow(/cancelled/);

      const binSrc = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new Uint8Array(pngBytes));
          c.close();
        },
      });
      let capturedBin: unknown[] = [];
      const teedBin = teeAndCaptureWebStream(binSrc, performance.now(), (frames) => {
        capturedBin = frames;
      }, { binary: true });
      await new Response(teedBin).arrayBuffer();
      expect((capturedBin[0] as { encoding: string }).encoding).toBe('base64');

      // P0 #3 & #4: auditCassetteForSecrets catches secrets in response.headers & mcpExchanges.notifications, and --fail-on-secrets=false exits 0!
      const taintedDir = join(tmp, 'tainted');
      mkdirSync(taintedDir, { recursive: true });
      const taintedCas = createEmptyCassette('tainted</script><script>alert(1)</script>');
      taintedCas.updatedAt = '2020-01-01T00:00:00.000Z';
      taintedCas.httpInteractions.push({
        id: 'http_001',
        kind: 'http-unary',
        recordedAt: '2020-01-01T00:00:00.000Z',
        fingerprint: protoFp,
        request: { method: 'GET', url: 'https://example.com', headers: {}, bodyText: '' },
        response: {
          status: 200,
          statusText: 'OK',
          headers: { 'set-cookie': 'session=Bearer ' + 'a'.repeat(28) },
          latencyMs: 1,
          bodyText: 'clean',
        },
      });
      taintedCas.mcpExchanges.push({
        id: 'mcp_001',
        recordedAt: '2020-01-01T00:00:00.000Z',
        transport: 'stdio',
        method: 'tools/call',
        canonicalParamsHash: computeMcpParamsHash('tools/call', {}).hash,
        canonicalParams: {},
        request: { jsonrpc: '2.0', id: 1, method: 'tools/call' },
        notifications: [
          {
            offsetMs: 1,
            message: { jsonrpc: '2.0', method: 'notifications/message', params: { key: 'AKIA' + 'IOSFODNN7EXAMPLE' } },
          },
        ],
        response: { jsonrpc: '2.0', id: 1, result: {} },
        durationMs: 2,
      });
      const taintedPath = join(taintedDir, 'tainted.agentvcr.json');
      saveCassetteFile(taintedPath, taintedCas);

      const findings = auditCassetteForSecrets(taintedCas, taintedPath);
      expect(findings.length).toBeGreaterThanOrEqual(2);

      expect((await captureIo(() => runCli(['verify', taintedDir, '--fail-on-secrets', '--json']))).code).toBe(1);
      const softVerify = await captureIo(() => runCli(['verify', taintedDir, '--fail-on-secrets=false', '--json']));
      expect(softVerify.code).toBe(0);
      expect(JSON.parse(softVerify.stdout).secretFindings.length).toBeGreaterThanOrEqual(2);
      expect((await captureIo(() => runCli(['verify', taintedDir, '--no-fail-on-secrets']))).code).toBe(0);
      expect((await captureIo(() => runCli(['verify', taintedDir, '--no-fail-on-secrets', '--max-age-days', '30']))).code).toBe(1);
      expect((await captureIo(() => runCli(['verify', taintedDir, '--max-age-days', '-1']))).code).toBe(2);

      // HTML timeline XSS escaping + CLI timeline/inspect/diff/migrate-polly --json
      const timelineHtmlPath = join(tmp, 'out.timeline.html');
      const tlOut = await captureIo(() => runCli(['timeline', taintedPath, '-o', timelineHtmlPath, '--json']));
      expect(tlOut.code).toBe(0);
      expect(JSON.parse(tlOut.stdout).htmlPath).toBe(timelineHtmlPath);
      const htmlText = readFileSync(timelineHtmlPath, 'utf8');
      expect(htmlText).not.toContain('</script><script>alert(1)');

      expect((await captureIo(() => runCli(['inspect', edgeCasPath]))).code).toBe(0);
      expect((await captureIo(() => runCli(['inspect', edgeCasPath, '--json']))).code).toBe(0);

      const diffMd = await captureIo(() => runCli(['diff', edgeCasPath, taintedPath]));
      expect(diffMd.code).toBe(0);
      expect(diffMd.stdout).toContain('AgentVCR Cassette Diff');
      const diffJson = await captureIo(() => runCli(['diff', edgeCasPath, taintedPath, '--json']));
      expect(JSON.parse(diffJson.stdout).addedCount).toBeGreaterThan(0);
      expect(formatCassetteComparisonMarkdown(compareCassettes(loadedEdge, taintedCas))).toContain('Summary');

      // Polly HAR single-file & directory migration with --json and bare \r SSE
      const harDir = join(tmp, 'polly');
      const harOut = join(tmp, 'polly-out');
      mkdirSync(harDir, { recursive: true });
      const harFile = join(harDir, 'recording.har');
      writeFileSync(
        harFile,
        JSON.stringify({
          log: {
            _recordingName: 'chat-sse',
            creator: { name: 'Polly.JS' },
            entries: [
              {
                time: 40,
                request: {
                  method: 'POST',
                  url: 'https://api.openai.com/v1/chat/completions?api_key=secret123',
                  headers: [{ name: 'Authorization', value: 'Bearer ' + 'b'.repeat(24) }],
                  postData: { text: '{"model":"gpt-4.1","stream":true}' },
                },
                response: {
                  status: 200,
                  headers: [{ name: 'Content-Type', value: 'text/event-stream' }],
                  content: {
                    text: 'data: {"choices":[{"delta":{"content":"Hi"}}]}\r\rdata: [DONE]\r\r',
                  },
                },
              },
            ],
          },
        }),
        'utf8',
      );
      symlinkSync(harDir, join(harDir, 'loop-link'));
      const singleHarCli = await captureIo(() => runCli(['migrate-polly', harFile, '-o', harOut, '--json']));
      expect(singleHarCli.code).toBe(0);
      expect(JSON.parse(singleHarCli.stdout).migratedCount).toBe(1);
      expect(migratePollyDirectory(harDir, harOut).migratedCount).toBe(1);
      expect(existsSync(join(harOut, 'chat-sse.agentvcr.json'))).toBe(true);

      // CLI version, help, and error branches
      expect((await captureIo(() => runCli(['--version']))).stdout.trim()).toBe(AGENTVCR_VERSION);
      expect((await captureIo(() => runCli(['--help']))).stdout).toContain('diff');
      expect((await captureIo(() => runCli(['unknown-cmd']))).code).toBe(2);
      expect((await captureIo(() => runCli(['proxy']))).code).toBe(2);
      expect((await captureIo(() => runCli(['mcp-replay']))).code).toBe(2);
      expect((await captureIo(() => runCli(['migrate-polly']))).code).toBe(2);
      expect((await captureIo(() => runCli(['inspect']))).code).toBe(2);
      expect((await captureIo(() => runCli(['diff', edgeCasPath]))).code).toBe(2);

      // Additional helper coverage
      expect(detectLlmDialect('https://api.openai.com/v1/embeddings', {})).toBe('openai-embeddings');
      expect(detectLlmDialect('https://mcp.local/rpc', { jsonrpc: '2.0' })).toBe('mcp-jsonrpc');
      expect(extractModelAndStreamFlag('gemini-generate', 'https://x/models/gemini-2.5-pro:generateContent', {})).toEqual({
        model: 'gemini-2.5-pro',
        isStreamingRequest: false,
      });
      expect(canonicalizeUrl('https://api.openai.com/v1/models?b=2&a=1', { urlMatchScope: 'pathname-only' })).toBe(
        '/v1/models',
      );
      expect(formatDriftErrorMessage(protoFp, 'empty.json', [])).toContain('0 recorded HTTP interactions');
      expect(resolveDefaultVcrMode('passthrough')).toBe('passthrough');
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('covers cassette-diff, CLI text/error branches, in-process MCP replay/update-missing, Polly HAR variants, SSE stream edge cases, FakeClientRequest, and AgentVcrProxyServer', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'agentvcr-cov-'));
    try {
      // 1. cassette-diff: unchanged, response-changed, removed, added across HTTP (unary + reconstructed toolCalls) & MCP
      const fp1 = computeRequestFingerprint({ method: 'POST', url: 'https://api.openai.com/v1/chat/completions', bodyText: '{"model":"gpt-4.1","messages":[{"role":"user","content":"1"}]}' });
      const fp2 = computeRequestFingerprint({ method: 'POST', url: 'https://api.openai.com/v1/chat/completions', bodyText: '{"model":"gpt-4.1","messages":[{"role":"user","content":"2"}]}' });
      const fp3 = computeRequestFingerprint({ method: 'GET', url: 'https://api.openai.com/v1/models' });
      const fp4 = computeRequestFingerprint({ method: 'GET', url: 'https://api.openai.com/v1/files' });

      const baseCas = createEmptyCassette('base');
      const headCas = createEmptyCassette('head');

      baseCas.httpInteractions.push(
        {
          id: 'http_001',
          kind: 'http-stream',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp1,
          request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', headers: {}, bodyText: '' },
          response: {
            status: 200,
            statusText: 'OK',
            headers: {},
            latencyMs: 10,
            reconstructed: {
              protocol: 'sse',
              provider: 'openai',
              model: 'gpt-4.1',
              eventCount: 2,
              ttftMs: 5,
              totalStreamMs: 10,
              assembledText: 'Hello v1',
              reasoningText: '',
              toolCalls: [{ id: 'c1', name: 'search', argumentsJson: '{"q":"a"}' }],
            },
          },
        },
        {
          id: 'http_002',
          kind: 'http-unary',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp2,
          request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', headers: {}, bodyText: '' },
          response: { status: 200, statusText: 'OK', headers: {}, latencyMs: 5, bodyText: 'same' },
        },
        {
          id: 'http_003',
          kind: 'http-unary',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp3,
          request: { method: 'GET', url: 'https://api.openai.com/v1/models', headers: {}, bodyText: '' },
          response: { status: 200, statusText: 'OK', headers: {}, latencyMs: 5, bodyText: 'removed-body' },
        },
      );

      headCas.httpInteractions.push(
        {
          id: 'http_001',
          kind: 'http-stream',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp1,
          request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', headers: {}, bodyText: '' },
          response: {
            status: 200,
            statusText: 'OK',
            headers: {},
            latencyMs: 25,
            reconstructed: {
              protocol: 'sse',
              provider: 'openai',
              model: 'gpt-4.1',
              eventCount: 2,
              ttftMs: 5,
              totalStreamMs: 25,
              assembledText: '',
              reasoningText: '',
              toolCalls: [],
            },
          },
        },
        {
          id: 'http_002',
          kind: 'http-unary',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp2,
          request: { method: 'POST', url: 'https://api.openai.com/v1/chat/completions', headers: {}, bodyText: '' },
          response: { status: 200, statusText: 'OK', headers: {}, latencyMs: 5, bodyText: 'same' },
        },
        {
          id: 'http_004',
          kind: 'http-unary',
          recordedAt: '2026-01-01T00:00:00.000Z',
          fingerprint: fp4,
          request: { method: 'GET', url: 'https://api.openai.com/v1/files', headers: {}, bodyText: '' },
          response: { status: 200, statusText: 'OK', headers: {}, latencyMs: 5 },
        },
      );

      const m1 = computeMcpParamsHash('tools/list', {}).hash;
      const m2 = computeMcpParamsHash('tools/call', { a: 1 }).hash;
      const m3 = computeMcpParamsHash('tools/call', { a: 2 }).hash;
      const m4 = computeMcpParamsHash('tools/call', { a: 3 }).hash;
      baseCas.mcpExchanges.push(
        { id: 'm1', recordedAt: '', transport: 'stdio', method: 'tools/list', canonicalParamsHash: m1, canonicalParams: {}, request: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, notifications: [], response: { jsonrpc: '2.0', id: 1, result: { v: 1 } }, durationMs: 1 },
        { id: 'm2', recordedAt: '', transport: 'stdio', method: 'tools/call', canonicalParamsHash: m2, canonicalParams: {}, request: { jsonrpc: '2.0', id: 2, method: 'tools/call' }, notifications: [], response: { jsonrpc: '2.0', id: 2, result: { ok: true } }, durationMs: 1 },
        { id: 'm3', recordedAt: '', transport: 'stdio', method: 'tools/call', canonicalParamsHash: m3, canonicalParams: {}, request: { jsonrpc: '2.0', id: 3, method: 'tools/call' }, notifications: [], response: { jsonrpc: '2.0', id: 3, result: { gone: true } }, durationMs: 1 },
      );
      headCas.mcpExchanges.push(
        { id: 'm1', recordedAt: '', transport: 'stdio', method: 'tools/list', canonicalParamsHash: m1, canonicalParams: {}, request: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, notifications: [], response: { jsonrpc: '2.0', id: 1, result: { v: 2 } }, durationMs: 1 },
        { id: 'm2', recordedAt: '', transport: 'stdio', method: 'tools/call', canonicalParamsHash: m2, canonicalParams: {}, request: { jsonrpc: '2.0', id: 2, method: 'tools/call' }, notifications: [], response: { jsonrpc: '2.0', id: 2, result: { ok: true } }, durationMs: 1 },
        { id: 'm4', recordedAt: '', transport: 'stdio', method: 'tools/call', canonicalParamsHash: m4, canonicalParams: {}, request: { jsonrpc: '2.0', id: 4, method: 'tools/call' }, notifications: [], response: { jsonrpc: '2.0', id: 4, result: { added: true } }, durationMs: 1 },
      );

      const cmp = compareCassettes(baseCas, headCas);
      expect(cmp.addedCount).toBe(2);
      expect(cmp.removedCount).toBe(2);
      expect(cmp.responseChangedCount).toBe(2);
      expect(cmp.unchangedCount).toBe(2);
      const md = formatCassetteComparisonMarkdown(cmp);
      expect(md).toContain('[RESPONSE-CHANGED]');
      expect(md).toContain('[REMOVED]');
      expect(md).toContain('[ADDED]');

      // 2. vitest-jest: env resolution, single-file & nested dir verification, bad schema JSON, createVcrSuite
      const prevMode = process.env.AGENTVCR_MODE;
      const prevCi = process.env.CI;
      try {
        process.env.AGENTVCR_MODE = 'replay';
        expect(resolveDefaultVcrMode()).toBe('replay');
        delete process.env.AGENTVCR_MODE;
        process.env.CI = 'true';
        expect(resolveDefaultVcrMode()).toBe('replay');
        delete process.env.CI;
        expect(resolveDefaultVcrMode()).toBe('auto');
      } finally {
        if (prevMode !== undefined) process.env.AGENTVCR_MODE = prevMode;
        else delete process.env.AGENTVCR_MODE;
        if (prevCi !== undefined) process.env.CI = prevCi;
        else delete process.env.CI;
      }

      expect(verifyCassetteDirectory(join(tmp, 'does-not-exist')).passed).toBe(true);
      const nestedVerifyDir = join(tmp, 'verify-nested', 'sub');
      mkdirSync(nestedVerifyDir, { recursive: true });
      const baseCasPath = join(nestedVerifyDir, 'base.agentvcr.json');
      baseCas.updatedAt = '2020-01-01T00:00:00.000Z';
      saveCassetteFile(baseCasPath, baseCas);
      const brokenCasPath = join(nestedVerifyDir, 'broken.agentvcr.json');
      writeFileSync(brokenCasPath, '{"schemaVersion":"wrong/v0"}', 'utf8');
      expect(() => loadCassetteFile(brokenCasPath)).toThrow(/Unsupported/);

      expect(verifyCassetteDirectory(baseCasPath, { failOnSecrets: false }).scannedFiles).toBe(1);
      const badVerifyCli = await captureIo(() =>
        runCli(['verify', join(tmp, 'verify-nested'), '--max-age-days', '10', '--fail-on-secrets=true']),
      );
      expect(badVerifyCli.code).toBe(1);
      expect(badVerifyCli.stderr).toContain('[SCHEMA ERROR]');
      expect(badVerifyCli.stderr).toContain('[STALE]');

      // CLI text outputs for timeline, inspect --html, migrate-polly file & dir with unsafe HAR, and error catch (--json vs text)
      const autoTlCli = await captureIo(() => runCli(['timeline', baseCasPath]));
      expect(autoTlCli.code).toBe(0);
      expect(autoTlCli.stdout).toContain('Exported HTML cassette timeline');
      const inspectHtmlCli = await captureIo(() =>
        runCli(['inspect', baseCasPath, '--html', join(tmp, 'insp.html')]),
      );
      expect(inspectHtmlCli.code).toBe(0);
      expect((await captureIo(() => runCli(['inspect', join(tmp, 'no-such.json')]))).code).toBe(2);
      const jsonErrCli = await captureIo(() => runCli(['inspect', join(tmp, 'no-such.json'), '--json']));
      expect(jsonErrCli.code).toBe(2);
      expect(JSON.parse(jsonErrCli.stdout).passed).toBe(false);

      // 3. polly-migrator: base64 SSE & binary HAR entries, single-frame SSE, duplicate headers, stream:true without event-stream header, unsafe _recordingName
      const richHarDir = join(tmp, 'rich-har', 'sub');
      mkdirSync(richHarDir, { recursive: true });
      const goodHarPath = join(richHarDir, 'good.har');
      const badHarPath = join(richHarDir, 'evil.har');
      const pngB64 = Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString('base64');
      const sseB64 = Buffer.from('data: {"choices":[{"delta":{"content":"B64"}}]}\n\n', 'utf8').toString('base64');
      writeFileSync(
        goodHarPath,
        JSON.stringify({
          log: {
            entries: [
              {
                request: {
                  method: 'POST',
                  url: 'https://api.openai.com/v1/chat/completions',
                  headers: [
                    { name: 'X-Tag', value: 'one' },
                    { name: 'X-Tag', value: 'two' },
                    { name: null },
                  ],
                  postData: { text: '{"model":"gpt-4.1","stream":true}' },
                },
                response: {
                  content: { encoding: 'base64', text: sseB64 },
                },
              },
              {
                time: 5,
                request: {},
                response: {
                  status: 200,
                  headers: [{ name: 'Content-Type', value: 'image/png' }],
                  content: { encoding: 'base64', text: pngB64 },
                },
              },
            ],
          },
        }),
        'utf8',
      );
      writeFileSync(
        badHarPath,
        JSON.stringify({ log: { _recordingName: '../../escape', entries: [] } }),
        'utf8',
      );

      const harOut2 = join(tmp, 'har-out2');
      const fileMigText = await captureIo(() => runCli(['migrate-polly', goodHarPath, '--out', harOut2]));
      expect(fileMigText.code).toBe(0);
      expect(fileMigText.stdout).toContain('Migrated 2 interaction(s)');
      const dirMigText = await captureIo(() => runCli(['migrate-polly', join(tmp, 'rich-har'), '--out', harOut2]));
      expect(dirMigText.code).toBe(0);
      expect(dirMigText.stderr).toContain('[BLOCKED UNSAFE HAR]');
      expect(() => convertPollyHarObject({ log: { _recordingName: '../bad' } }, 'fb')).toThrow(/CVE-2026-19897/);

      // 4. In-process McpStdioVcr offline replay, sequential duplicate fallback, replay miss, update-missing, & runMcpStdioReplayServer
      const mcpCasPath = join(tmp, 'inproc-mcp.agentvcr.json');
      const mcpCas = createEmptyCassette('inproc-mcp');
      mcpCas.mcpExchanges.push(
        {
          id: 'mcp_001',
          recordedAt: '2026-01-01T00:00:00.000Z',
          transport: 'stdio',
          method: 'initialize',
          canonicalParamsHash: computeMcpParamsHash('initialize', { capabilities: {} }).hash,
          canonicalParams: { capabilities: {} },
          request: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { capabilities: {} } },
          notifications: [{ offsetMs: 1, message: { jsonrpc: '2.0', method: 'notifications/progress', params: { pct: 50 } } }],
          response: { jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-11-25' } },
          durationMs: 2,
        },
        {
          id: 'mcp_002',
          recordedAt: '2026-01-01T00:00:00.000Z',
          transport: 'stdio',
          method: 'notifications/initialized',
          canonicalParamsHash: computeMcpParamsHash('notifications/initialized', {}).hash,
          canonicalParams: {},
          request: { jsonrpc: '2.0', method: 'notifications/initialized' },
          notifications: [],
          response: null,
          durationMs: 0,
        },
      );
      saveCassetteFile(mcpCasPath, mcpCas);

      const seenNotifs: unknown[] = [];
      const offlineMcp = new McpStdioVcr({
        cassettePath: mcpCasPath,
        mode: 'auto',
        onNotification: (n) => seenNotifs.push(n),
      });
      expect(offlineMcp.isReplayingOffline).toBe(true);
      await offlineMcp.start(); // no-op when replaying offline
      const rInit1 = await offlineMcp.request('initialize', { capabilities: {}, clientInfo: { name: 'a', version: '1' } }, 10);
      expect(rInit1.id).toBe(10);
      // Second call exercises already-consumed duplicate fallback!
      const rInit2 = await offlineMcp.request('initialize', { capabilities: {} }, 11);
      expect(rInit2.id).toBe(11);
      expect(seenNotifs.length).toBe(2);
      await offlineMcp.notify('notifications/initialized', {});
      await expect(offlineMcp.request('tools/call', { name: 'missing' }, 12)).rejects.toThrow(/MCP replay miss/);
      await offlineMcp.stop();

      // Exercise runMcpStdioReplayServer in-process with PassThrough streams
      const inStream = new PassThrough();
      const outChunks: string[] = [];
      const outStream = {
        write(chunk: string | Uint8Array) {
          outChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
          return true;
        },
      };
      const srvPromise = runMcpStdioReplayServer(mcpCasPath, { input: inStream, output: outStream });
      inStream.write('\n');
      inStream.write('not-valid-json\n');
      inStream.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { capabilities: {} } }) + '\n');
      inStream.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
      inStream.write(JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/missing', params: {} }) + '\n');
      inStream.end();
      expect(await srvPromise).toBe(0);
      const joinedOut = outChunks.join('');
      expect(joinedOut).toContain('notifications/progress');
      expect(joinedOut).toContain('"code":-32603');

      // 5. sse-stream edge branches: null contentType, ndjson/jsonl, raw-chunks, base64 frames, speedup pacing, cancel(), pre-aborted signal
      expect(isStreamingContentType(null)).toBe(false);
      expect(isStreamingContentType('application/x-ndjson')).toBe(true);
      expect(isStreamingContentType('application/jsonl')).toBe(true);
      const parsedEv = parseSseEventsFromText(': comment\nid: 7\nevent: delta\nflagonly\ndata: hello\ndata: world\n\n');
      expect(parsedEv[0]).toEqual({ event: 'delta', id: '7', data: 'hello\nworld' });

      expect(computeReplayDelayMs(100, 'instant')).toBe(0);
      expect(computeReplayDelayMs(100, 'realtime')).toBe(100);
      expect(computeReplayDelayMs(100, { speedup: 10 })).toBe(10);

      const rawSummary = reconstructStreamSummary(
        [{ offsetMs: 2, encoding: 'base64', data: Buffer.from('not-json-line\n{"choices":[{"delta":{"reasoning_content":"think"}}]}', 'utf8').toString('base64') }],
        'application/x-ndjson',
        'openai-chat',
        null,
      );
      expect(rawSummary.protocol).toBe('ndjson');
      expect(rawSummary.reasoningText).toBe('think');
      expect(reconstructStreamSummary([], 'text/plain', 'generic-http', null).protocol).toBe('raw-chunks');

      // teeAndCaptureWebStream cancel()
      const cancelSrc = new ReadableStream<Uint8Array>({
        pull(c) {
          c.enqueue(new TextEncoder().encode('chunk'));
        },
      });
      let cancelCaptured = 0;
      const teedCancel = teeAndCaptureWebStream(cancelSrc, performance.now(), (f) => {
        cancelCaptured = f.length;
      });
      const cr = teedCancel.getReader();
      await cr.read();
      await cr.cancel('stop-early');
      expect(cancelCaptured).toBe(1);

      // createReplayedWebStream with pre-aborted signal & base64 chunk + speedup pacing
      const preAborted = new AbortController();
      preAborted.abort(new Error('pre-aborted'));
      const abortedStream = createReplayedWebStream([{ offsetMs: 1, encoding: 'utf8', data: 'x' }], 'instant', preAborted.signal);
      await expect(abortedStream.getReader().read()).rejects.toThrow(/pre-aborted/);

      const b64Replay = createReplayedWebStream(
        [{ offsetMs: 2, encoding: 'base64', data: Buffer.from('OK!', 'utf8').toString('base64') }],
        { speedup: 20 },
      );
      expect(await new Response(b64Replay).text()).toBe('OK!');

      // 6. http-interceptor: passthroughHosts, strictUnusedEntries, allowSequentialDuplicates:false, replay-time urlMatchScope, FakeClientRequest methods, withVcr/createVcrSuite, and AgentVcrProxyServer
      const demoUpstream = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ url: req.url, method: req.method, xTest: req.headers['x-test'] ?? null }));
      });
      await new Promise<void>((r) => demoUpstream.listen(0, '127.0.0.1', () => r()));
      const upPort = (demoUpstream.address() as AddressInfo).port;
      const upOrigin = `http://127.0.0.1:${upPort}`;

      try {
        const suite = createVcrSuite({ cassettesRootDir: tmp, mode: 'record' });
        await suite.run('suite-record', async () => {
          // Exercise fetch with Headers & array tuples + http.get + FakeClientRequest methods
          const r1 = await fetch(`${upOrigin}/one`, {
            headers: [['X-Arr', '1'], ['X-Arr', '2']],
          });
          expect(r1.status).toBe(200);

          const bodyViaHttp = await new Promise<string>((resolveBody, rejectBody) => {
            const creq = http.request(`${upOrigin}/two`, { method: 'POST', headers: { 'x-init': ['a', 'b'] } }, (res) => {
              const bufs: Buffer[] = [];
              res.on('data', (c) => bufs.push(Buffer.from(c)));
              res.on('end', () => resolveBody(Buffer.concat(bufs).toString('utf8')));
            });
            creq.on('error', rejectBody);
            creq.setHeader('X-Test', ['v1', 'v2']);
            expect(creq.getHeader('x-test')).toBe('v1, v2');
            creq.setHeader('X-Remove', 123);
            creq.removeHeader('X-Remove');
            creq.flushHeaders();
            creq.setNoDelay(true);
            creq.setSocketKeepAlive(true);
            creq.setTimeout(5000, () => {});
            creq.write('part1', 'utf8', () => {});
            creq.end('part2', () => {});
          });
          expect(JSON.parse(bodyViaHttp).xTest).toBe('v1, v2');

          await new Promise<void>((resolveGet, rejectGet) => {
            http.get(`${upOrigin}/three`, (res) => {
              res.resume();
              res.on('end', () => resolveGet());
            }).on('error', rejectGet);
          });
        });

        const suiteCasPath = join(tmp, 'suite-record.agentvcr.json');
        // Replay against a DIFFERENT port using urlMatchScope: 'pathname-and-query', and test strictUnusedEntries violation
        await expect(
          withVcr(
            {
              cassettePath: suiteCasPath,
              mode: 'replay',
              strictUnusedEntries: true,
              allowSequentialDuplicates: false,
              canonicalizer: { urlMatchScope: 'pathname-and-query' },
            },
            async () => {
              const r = await fetch('http://127.0.0.1:65532/one');
              expect((await r.json() as { url: string }).url).toBe('/one');
              // allowSequentialDuplicates: false makes a second call to /one miss!
              await expect(fetch('http://127.0.0.1:65532/one')).rejects.toThrow(/Strict replay cache miss/);
            },
          ),
        ).rejects.toThrow(/strictUnusedEntries violation/);

        // Passthrough host & FakeClientRequest abort/destroy + https.get offline replay
        await withVcr(
          {
            cassettePath: suiteCasPath,
            mode: 'replay',
            passthroughHosts: [`127.0.0.1:${upPort}`],
            canonicalizer: { urlMatchScope: 'pathname-and-query' },
          },
          async () => {
            const livePt = await fetch(`${upOrigin}/unrecorded-live-passthrough`);
            expect(livePt.status).toBe(200);

            await new Promise<void>((r) => {
              const req = https.get('https://example.invalid/one', (res: http.IncomingMessage) => {
                res.resume();
                res.on('end', () => r());
              });
              req.on('error', () => r());
            });

            const abortedReq = http.request('http://example.invalid/abort-me');
            let sawAbort = false;
            abortedReq.on('abort', () => {
              sawAbort = true;
            });
            abortedReq.abort();
            expect(sawAbort).toBe(true);

            const destroyedReq = http.request('http://example.invalid/destroy-me');
            let sawErr = false;
            destroyedReq.on('error', () => {
              sawErr = true;
            });
            destroyedReq.destroy(new Error('boom'));
            expect(sawErr).toBe(true);
          },
        );

        // AgentVcrProxyServer live record -> offline replay
        const proxyCas = join(tmp, 'proxy.agentvcr.json');
        const proxyRec = new AgentVcrProxyServer({
          targetOrigin: upOrigin,
          cassettePath: proxyCas,
          mode: 'record',
          port: 0,
        });
        const pInfo = await proxyRec.start();
        expect(proxyRec.port).toBe(pInfo.port);
        const pr1 = await fetch(`${pInfo.baseUrl}/proxied?x=1`);
        expect((await pr1.json() as { url: string }).url).toBe('/proxied?x=1');
        await proxyRec.stop();

        const proxyRep = new AgentVcrProxyServer({
          targetOrigin: 'http://127.0.0.1:65533',
          cassettePath: proxyCas,
          mode: 'replay',
          port: 0,
        });
        const pRepInfo = await proxyRep.start();
        const pr2 = await fetch(`${pRepInfo.baseUrl}/proxied?x=1`);
        expect((await pr2.json() as { url: string }).url).toBe('/proxied?x=1');
        const prMiss = await fetch(`${pRepInfo.baseUrl}/missing-route`);
        expect(prMiss.status).toBe(502);
        await proxyRep.stop();

        // Exercise Request/URL/Uint8Array/ArrayBuffer/DataView fetch inputs, idempotent start/stop, passthrough mode, options-object http.request, proxy POST & CLI proxy SIGINT
        const extraCas = join(tmp, 'extra.agentvcr.json');
        const sess = new AgentVcrSession({ cassettePath: extraCas, mode: 'auto' });
        sess.start();
        sess.start(); // idempotent second start
        await fetch(new Request(`${upOrigin}/req-obj`, { method: 'POST', body: 'hello-req' }));
        await fetch(new URL(`${upOrigin}/buf-u8`), { method: 'POST', body: new Uint8Array([1, 2, 3]) });
        const ab = new Uint8Array([4, 5, 6]).buffer;
        await fetch(`${upOrigin}/buf-ab`, { method: 'POST', body: ab });
        await fetch(`${upOrigin}/buf-dv`, { method: 'POST', body: new DataView(ab) });
        await new Promise<void>((resolveOpt, rejectOpt) => {
          const r = http.request({ host: `127.0.0.1:${upPort}`, method: 'POST' }, (res) => {
            res.resume();
            res.on('end', () => resolveOpt());
          });
          r.on('error', rejectOpt);
          r.write(Buffer.from('a'), () => {});
          r.end(Buffer.from('b'));
          r.end(); // idempotent second end
        });
        await sess.stop();
        await sess.stop(); // idempotent second stop

        // Replay second session in auto mode + aborted replay signal
        const autoRep = new AgentVcrSession({ cassettePath: extraCas, mode: 'auto' }).start();
        const rAgain1 = await fetch(new Request(`${upOrigin}/req-obj`, { method: 'POST', body: 'hello-req' }));
        expect(rAgain1.status).toBe(200);
        // Second identical call hits consumed duplicate fallback!
        const rAgain2 = await fetch(new Request(`${upOrigin}/req-obj`, { method: 'POST', body: 'hello-req' }));
        expect(rAgain2.status).toBe(200);
        const abSig = new AbortController();
        abSig.abort(new Error('already-aborted'));
        await expect(fetch(`${upOrigin}/buf-u8`, { method: 'POST', body: new Uint8Array([1, 2, 3]), signal: abSig.signal })).rejects.toThrow();
        await autoRep.stop();

        // Passthrough session mode
        const ptSess = new AgentVcrSession({ cassettePath: join(tmp, 'pt.agentvcr.json'), mode: 'passthrough' }).start();
        expect((await fetch(`${upOrigin}/pt-check`, { method: 'POST', body: 'pt' })).status).toBe(200);
        await new Promise<void>((resolvePt, rejectPt) => {
          http.get({ hostname: '127.0.0.1', port: upPort, path: '/pt-http' }, (res) => {
            res.resume();
            res.on('end', () => resolvePt());
          }).on('error', rejectPt);
        });
        await ptSess.stop();

        // Proxy POST body & idempotent start + CLI proxy SIGINT lifecycle & shorthand flags
        const proxyPost = new AgentVcrProxyServer({
          targetOrigin: upOrigin,
          cassettePath: join(tmp, 'proxy-post.agentvcr.json'),
          cassettesRootDir: tmp,
          scrubber: { redactHeaders: ['x-extra'] },
          port: 0,
        });
        const pp1 = await proxyPost.start();
        const pp2 = await proxyPost.start();
        expect(pp1.port).toBe(pp2.port);
        expect((await fetch(`${pp1.baseUrl}/post-body`, { method: 'POST', body: '{"x":1}' })).status).toBe(200);
        await proxyPost.stop();

        setTimeout(() => {
          process.emit('SIGINT', 'SIGINT');
        }, 40);
        const cliProxyRes = await captureIo(() =>
          runCli(['proxy', '--target', upOrigin, '--cassette', join(tmp, 'cli-proxy.agentvcr.json'), '--port', '0', '--realtime']),
        );
        expect(cliProxyRes.code).toBe(0);
        expect((await captureIo(() => runCli(['-h']))).code).toBe(0);
        expect((await captureIo(() => runCli(['-v']))).code).toBe(0);
        expect((await captureIo(() => runCli(['migrate-polly', join(tmp, 'rich-har'), '--json', `-o=${harOut2}`]))).code).toBe(0);
      } finally {
        await new Promise<void>((r) => demoUpstream.close(() => r()));
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
