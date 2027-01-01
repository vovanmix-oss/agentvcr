import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

/**
 * REAL-WORLD MULTI-PROCESS LIVE SCENARIO VERIFICATION FOR AGENTVCR
 *
 * Tests real TCP streaming LLM servers, real Node `http.request` + `fetch` dual-layer
 * interception, multi-turn ephemeral tool-call ID drift after upstream server shutdown,
 * split-chunk secret redaction on disk, real child-process MCP 2025-11-25 `stdio` server
 * recording followed by server deletion + standalone `agentvcr mcp-replay` subprocess,
 * language-agnostic `AgentVcrProxyServer` driven by a real Python 3 client, Polly.JS
 * `.har` directory migration + live CVE-2026-19897 path-traversal exploit blocking,
 * bundled GitHub Action `action/cli.mjs verify --fail-on-secrets`, and HTML timeline export!
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const requireCjs = createRequire(import.meta.url);

function step(msg) {
  process.stdout.write(`\n[REAL-SCENARIO] ${msg}\n`);
}

function nodeHttpPostJson(urlStr, headers, bodyObj) {
  return new Promise((resolvePromise, rejectPromise) => {
    const u = new URL(urlStr);
    const payload = Buffer.from(JSON.stringify(bodyObj), 'utf8');
    const req = http.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': payload.length,
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(Buffer.from(c)));
        res.on('end', () => {
          resolvePromise({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', rejectPromise);
    req.end(payload);
  });
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentvcr-live-e2e-'));
  try {
    // 1. Verify CommonJS require('./dist/index.cjs') and ESM import
    step('1/8 Verifying dual CommonJS require("./dist/index.cjs") & ESM SDK exports');
    const cjs = requireCjs(path.join(REPO_ROOT, 'dist/index.cjs'));
    const esm = await import(path.join(REPO_ROOT, 'dist/index.js'));
    assert.equal(typeof cjs.AgentVcrSession, 'function');
    assert.equal(typeof cjs.McpStdioVcr, 'function');
    assert.equal(typeof esm.withVcr, 'function');

    // 2. Real Upstream Streaming LLM HTTP Server (Anthropic SSE via `fetch` + OpenAI SSE via `node:http.request`)
    step('2/8 Recording live 2-turn streaming Anthropic SSE (`fetch`) + OpenAI SSE (`http.request`), shutting down server, and replaying offline with drifted IDs & timestamps');
    let upstreamHits = 0;
    const mockLlmServer = http.createServer(async (req, res) => {
      upstreamHits++;
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));

      if (req.url?.startsWith('/v1/messages')) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });

        const hasToolResult = JSON.stringify(body.messages).includes('tool_result');
        if (!hasToolResult) {
          // Turn 1: Stream a tool_use call
          res.write('event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4","usage":{"input_tokens":220,"output_tokens":1}}}\n\n');
          await new Promise((r) => setTimeout(r, 8));
          res.write('event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_LIVE_9911","name":"check_inventory"}}\n\n');
          await new Promise((r) => setTimeout(r, 8));
          res.write('event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"sku\\":\\"GPU-H200\\"}"}}\n\n');
          res.end('event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":25}}\n\n');
        } else {
          // Turn 2: Intentionally split a live secret RIGHT ACROSS two TCP write() chunks to prove cross-chunk scrubbing!
          res.write('event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4","usage":{"input_tokens":340,"output_tokens":1}}}\n\n');
          res.write('event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" GPU-H200 in stock (14 units). Debug key ' + ['sk','ant','api03','SPLIT_BOUNDARY_'].join('-') + '');
          await new Promise((r) => setTimeout(r, 10));
          res.write('SECRET_9876543210abcdef scrubbed!"}}\n\n');
          res.end('event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":32}}\n\n');
        }
        return;
      }

      if (req.url?.startsWith('/v1/chat/completions')) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.write('data: {"model":"gpt-4.1-mini","choices":[{"index":0,"delta":{"content":"Order confirmed"}}]}\n\n');
        res.end('data: [DONE]\n\n');
        return;
      }

      res.writeHead(404).end();
    });

    await new Promise((r) => mockLlmServer.listen(0, '127.0.0.1', r));
    const llmPort = mockLlmServer.address().port;
    const llmBase = `http://127.0.0.1:${llmPort}`;
    const multiTurnCassette = path.join(tmpDir, 'cassettes', 'multi-turn-agent.agentvcr.json');

    const runTwoTurnAgent = async (runTag, syntheticToolIdOverride = null) => {
      // Turn 1 via globalThis.fetch
      const r1 = await fetch(`${llmBase}/v1/messages`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': ['sk','ant','api03','LIVE_HEADER_KEY_112233445566778899'].join('-'),
          'x-request-id': `req-${runTag}-1`,
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4',
          stream: true,
          max_tokens: 256,
          metadata: { trace_id: `trace-${runTag}` },
          system: `Current timestamp: ${new Date().toISOString()} — You are a warehouse assistant.`,
          messages: [{ role: 'user', content: 'How many GPU-H200 units are available?' }],
        }),
      });
      assert.equal(r1.status, 200);
      const t1Sse = await r1.text();
      assert.ok(t1Sse.includes('check_inventory'));

      // Turn 2: caller passes a DIFFERENT tool_use_id during replay to prove alpha-renaming!
      const usedToolId = syntheticToolIdOverride ?? 'toolu_LIVE_9911';
      const r2 = await fetch(`${llmBase}/v1/messages`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': ['sk','ant','api03','DIFFERENT_KEY_ON_REPLAY_0000000000'].join('-'),
          'x-request-id': `req-${runTag}-2`,
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4',
          stream: true,
          max_tokens: 256,
          system: `Current timestamp: ${new Date(Date.now() + 99999).toISOString()} — You are a warehouse assistant.`,
          messages: [
            { role: 'user', content: 'How many GPU-H200 units are available?' },
            {
              role: 'assistant',
              content: [{ type: 'tool_use', id: usedToolId, name: 'check_inventory', input: { sku: 'GPU-H200' } }],
            },
            {
              role: 'user',
              content: [{ type: 'tool_result', tool_use_id: usedToolId, content: '{"qty":14}' }],
            },
          ],
        }),
      });
      const t2Sse = await r2.text();
      assert.ok(t2Sse.includes('14 units'));

      // Legacy Node `http.request` call (e.g. axios / custom SDK) in the same workflow!
      const r3 = await nodeHttpPostJson(
        `${llmBase}/v1/chat/completions`,
        { authorization: 'Bearer ' + ['sk','proj','NODE_HTTP_SECRET_12345678901234567890'].join('-') },
        {
          model: 'gpt-4.1-mini',
          stream: true,
          messages: [{ role: 'user', content: 'Confirm GPU-H200 reservation' }],
        },
      );
      assert.equal(r3.status, 200);
      assert.ok(r3.text.includes('Order confirmed'));
    };

    const canonicalizerOpts = {
      volatileTextPatterns: [
        { pattern: /Current timestamp: [0-9T:.-]+Z/g, replacement: 'Current timestamp: <ISO>' },
      ],
    };

    // Record live against running server
    await esm.withVcr(
      {
        cassettePath: multiTurnCassette,
        mode: 'record',
        canonicalizer: canonicalizerOpts,
      },
      async () => {
        await runTwoTurnAgent('live-record');
      },
    );
    assert.equal(upstreamHits, 3);

    // SHUT DOWN UPSTREAM SERVER COMPLETELY — proving 100% offline replay!
    await new Promise((r) => mockLlmServer.close(r));

    const replayStart = performance.now();
    await esm.withVcr(
      {
        cassettePath: multiTurnCassette,
        mode: 'replay',
        strictUnusedEntries: true,
        canonicalizer: canonicalizerOpts,
      },
      async () => {
        await runTwoTurnAgent('offline-ci-replay', 'toolu_COMPLETELY_DIFFERENT_ID_777');
      },
    );
    const replayElapsedMs = performance.now() - replayStart;
    assert.equal(upstreamHits, 3, 'Zero network hits allowed during offline replay');
    assert.ok(replayElapsedMs < 250, `Expected fast instant replay, took ${replayElapsedMs}ms`);

    // Verify zero secrets leaked onto disk (including the split-chunk Anthropic secret!)
    const rawCassetteText = fs.readFileSync(multiTurnCassette, 'utf8');
    assert.equal(rawCassetteText.includes('SPLIT_BOUNDARY_SECRET'), false);
    assert.equal(rawCassetteText.includes('LIVE_HEADER_KEY'), false);
    assert.equal(rawCassetteText.includes('NODE_HTTP_SECRET'), false);
    const parsedCas = JSON.parse(rawCassetteText);
    assert.equal(parsedCas.httpInteractions[0].response.reconstructed.toolCalls[0].name, 'check_inventory');

    // 3. Real Child-Process MCP 2025-11-25 `stdio` Server -> Record -> DELETE SERVER -> Replay via `agentvcr mcp-replay` CLI!
    step('3/8 Recording real child-process MCP 2025-11-25 stdio server, deleting server script, and replaying via `agentvcr mcp-replay` subprocess');
    const mcpServerScript = path.join(tmpDir, 'real-mcp-server.mjs');
    const mcpCassette = path.join(tmpDir, 'cassettes', 'postgres-mcp.agentvcr.json');

    fs.writeFileSync(
      mcpServerScript,
      `
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, terminal: false });
for await (const line of rl) {
  if (!line.trim()) continue;
  const msg = JSON.parse(line);
  if (!('id' in msg)) continue; // notification
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: 'pg-mcp', version: '1.0.0' }
      }
    }) + '\\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { tools: [{ name: 'run_query', inputSchema: { type: 'object' } }] }
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    // Emit interleaved progress notification before final result + include secret to test MCP scrubbing!
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      method: 'notifications/message',
      params: { level: 'info', data: 'Executing SQL read-only query' }
    }) + '\\n');
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        content: [{ type: 'text', text: 'Rows: 42 | token ' + ['ghp','1234567890abcdefghijklmnopqrstuv'].join('_') }]
      }
    }) + '\\n');
  }
}
`,
      'utf8',
    );

    const mcpRecorder = new esm.McpStdioVcr({
      cassettePath: mcpCassette,
      mode: 'record',
      command: process.execPath,
      args: [mcpServerScript],
    });
    await mcpRecorder.start();
    const initResp = await mcpRecorder.request('initialize', {
      protocolVersion: '2025-11-25',
      clientInfo: { name: 'vitest-agent', version: '0.1.0' },
    }, 1);
    assert.equal(initResp.result.protocolVersion, '2025-11-25');
    await mcpRecorder.notify('notifications/initialized', {});
    const listResp = await mcpRecorder.request('tools/list', {}, 2);
    assert.equal(listResp.result.tools[0].name, 'run_query');
    const callResp = await mcpRecorder.request('tools/call', {
      name: 'run_query',
      arguments: { sql: 'SELECT COUNT(*) FROM orders' },
    }, 3);
    assert.ok(callResp.result.content[0].text.includes('Rows: 42'));
    await mcpRecorder.stop();

    // DELETE THE MCP SERVER FROM DISK so offline replay CANNOT touch it!
    fs.unlinkSync(mcpServerScript);
    assert.equal(fs.existsSync(mcpCassette), true);
    assert.equal(fs.readFileSync(mcpCassette, 'utf8').includes(['ghp','1234567890'].join('_')), false);

    // Spawn standalone `node dist/cli.js mcp-replay --cassette ...` and talk JSON-RPC over stdio with NEW IDs (901, 902)!
    const replayChild = spawn(
      process.execPath,
      [path.join(REPO_ROOT, 'dist/cli.js'), 'mcp-replay', '--cassette', mcpCassette],
      { stdio: ['pipe', 'pipe', 'pipe'] },
    );
    const replayLines = [];
    const replayRl = createInterface({ input: replayChild.stdout });
    replayRl.on('line', (l) => {
      if (l.trim()) replayLines.push(JSON.parse(l));
    });

    replayChild.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 901,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', clientInfo: { name: 'vitest-agent', version: '9.9.9' } },
      }) + '\n',
    );
    replayChild.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 902,
        method: 'tools/call',
        params: { arguments: { sql: 'SELECT COUNT(*) FROM orders' }, name: 'run_query' },
      }) + '\n',
    );
    replayChild.stdin.end();
    await new Promise((r) => replayChild.once('close', r));

    const resp901 = replayLines.find((m) => m.id === 901);
    const resp902 = replayLines.find((m) => m.id === 902);
    const notifMsg = replayLines.find((m) => m.method === 'notifications/message');
    assert.equal(resp901.result.serverInfo.name, 'pg-mcp');
    assert.ok(notifMsg, 'Expected recorded server notification to replay over stdio');
    assert.ok(resp902.result.content[0].text.includes('<REDACTED:GITHUB_TOKEN>'));

    // 4. Language-Agnostic `AgentVcrProxyServer` Tested with a Real Python 3 Client!
    step('4/8 Recording & replaying chunked SSE for a real Python 3 client via `AgentVcrProxyServer`');
    const pyUpstream = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('data: {"choices":[{"delta":{"content":"Hello from Python proxy"}}]}\n\n');
      res.end('data: [DONE]\n\n');
    });
    await new Promise((r) => pyUpstream.listen(0, '127.0.0.1', r));
    const pyUpPort = pyUpstream.address().port;
    const proxyCassette = path.join(tmpDir, 'cassettes', 'python-proxy.agentvcr.json');

    const proxyRecord = new esm.AgentVcrProxyServer({
      targetOrigin: `http://127.0.0.1:${pyUpPort}`,
      cassettePath: proxyCassette,
      mode: 'record',
    });
    const pRecInfo = await proxyRecord.start();

    const runPythonClient = (proxyBaseUrl) =>
      new Promise((resolvePy, rejectPy) => {
        const py = spawn('python3', [
          '-c',
          `
import json, urllib.request
req = urllib.request.Request(
    "${proxyBaseUrl}/v1/chat/completions",
    data=json.dumps({"model": "gpt-4.1-nano", "stream": True, "messages": [{"role": "user", "content": "ping"}]}).encode("utf-8"),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + "-".join(["sk","proj","PYTHON_CLIENT_KEY_12345678901234"])},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as r:
    print(r.read().decode("utf-8"))
`,
        ]);
        let out = '';
        let err = '';
        py.stdout.on('data', (d) => { out += d.toString('utf8'); });
        py.stderr.on('data', (d) => { err += d.toString('utf8'); });
        py.on('close', (code) => (code === 0 ? resolvePy(out) : rejectPy(new Error(err || `exit ${code}`))));
      });

    const pyLiveOut = await runPythonClient(pRecInfo.baseUrl);
    assert.ok(pyLiveOut.includes('Hello from Python proxy'));
    await proxyRecord.stop();
    await new Promise((r) => pyUpstream.close(r)); // Kill upstream server!

    // Replay into Python client with upstream dead and pointing at unused target port
    const proxyReplay = new esm.AgentVcrProxyServer({
      targetOrigin: 'http://127.0.0.1:9',
      cassettePath: proxyCassette,
      mode: 'replay',
    });
    const pRepInfo = await proxyReplay.start();
    const pyReplayOut = await runPythonClient(pRepInfo.baseUrl);
    assert.ok(pyReplayOut.includes('Hello from Python proxy'));
    await proxyReplay.stop();

    // 5. Real Polly.JS `.har` Migration + Adversarial CVE-2026-19897 Exploit Blocking
    step('5/8 Migrating Polly.JS `.har` directory while blocking adversarial CVE-2026-19897 traversal archive');
    const pollyDir = path.join(tmpDir, 'polly-har');
    const migratedOutDir = path.join(tmpDir, 'migrated-cassettes');
    fs.mkdirSync(path.join(pollyDir, 'checkout_1a2b3c4d'), { recursive: true });
    fs.mkdirSync(path.join(pollyDir, 'evil_99999999'), { recursive: true });

    fs.writeFileSync(
      path.join(pollyDir, 'checkout_1a2b3c4d', 'recording.har'),
      JSON.stringify({
        log: {
          _recordingName: 'polly-openai-greeting',
          creator: { name: 'Polly.JS', version: '6.0.6' },
          entries: [
            {
              startedDateTime: '2026-05-01T12:00:00.000Z',
              time: 45,
              request: {
                method: 'POST',
                url: 'https://api.openai.com/v1/chat/completions',
                headers: [
                  { name: 'Authorization', value: 'Bearer ' + ['sk','proj','LEAKED_BY_POLLY_1234567890abcdef'].join('-') },
                  { name: 'Content-Type', value: 'application/json' },
                ],
                postData: {
                  text: JSON.stringify({
                    model: 'gpt-4o-mini',
                    stream: true,
                    messages: [{ role: 'user', content: 'Migrated from Polly!' }],
                  }),
                },
              },
              response: {
                status: 200,
                statusText: 'OK',
                headers: [{ name: 'content-type', value: 'text/event-stream' }],
                content: {
                  mimeType: 'text/event-stream',
                  text: 'data: {"model":"gpt-4o-mini","choices":[{"delta":{"content":"Polly migration works!"}}]}\n\ndata: [DONE]\n\n',
                },
              },
            },
          ],
        },
      }),
      'utf8',
    );

    const pwnTarget = path.join(tmpDir, 'cve-2026-19897-escaped');
    fs.writeFileSync(
      path.join(pollyDir, 'evil_99999999', 'recording.har'),
      JSON.stringify({
        log: {
          _recordingName: '../../cve-2026-19897-escaped',
          entries: [],
        },
      }),
      'utf8',
    );

    const migJson = execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'dist/cli.js'), 'migrate-polly', pollyDir, '--out', migratedOutDir, '--json'],
      { encoding: 'utf8' },
    );
    const migReport = JSON.parse(migJson);
    assert.equal(migReport.migratedCount, 1);
    assert.equal(migReport.rejectedUnsafePaths.length, 1);
    assert.equal(fs.existsSync(`${pwnTarget}.agentvcr.json`), false, 'CVE-2026-19897 traversal file must NOT exist');

    // Replay a real `fetch` call directly off the migrated Polly.JS cassette!
    const migratedCassetteFile = path.join(migratedOutDir, 'polly-openai-greeting.agentvcr.json');
    await esm.withVcr({ cassettePath: migratedCassetteFile, mode: 'replay' }, async () => {
      const resp = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          model: 'gpt-4o-mini',
          stream: true,
          messages: [{ role: 'user', content: 'Migrated from Polly!' }],
        }),
      });
      const txt = await resp.text();
      assert.ok(txt.includes('Polly migration works!'));
    });

    // 6. Bundled GitHub Action `action/cli.mjs verify --fail-on-secrets`
    step('6/8 Auditing clean vs secret-tainted cassettes via bundled GitHub Action `action/cli.mjs`');
    execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'action/cli.mjs'), 'verify', path.join(tmpDir, 'cassettes'), '--fail-on-secrets'],
      { stdio: 'pipe' },
    );

    const taintedDir = path.join(tmpDir, 'tainted');
    fs.mkdirSync(taintedDir, { recursive: true });
    const taintedObj = JSON.parse(fs.readFileSync(migratedCassetteFile, 'utf8'));
    taintedObj.httpInteractions[0].request.bodyText = 'Leaked AWS key ' + 'AKIA' + 'IOSFODNN7EXAMPLE in cassette';
    fs.writeFileSync(path.join(taintedDir, 'bad.agentvcr.json'), JSON.stringify(taintedObj), 'utf8');

    let verifyCode = 0;
    try {
      execFileSync(
        process.execPath,
        [path.join(REPO_ROOT, 'action/cli.mjs'), 'verify', taintedDir, '--fail-on-secrets'],
        { stdio: 'pipe' },
      );
    } catch (err) {
      verifyCode = err.status ?? 1;
    }
    assert.equal(verifyCode, 1, 'Expected action/cli.mjs verify --fail-on-secrets to fail with exit code 1');

    // 7. Pinpoint CI Drift Error + Standalone HTML Cassette Timeline Export
    step('7/8 Verifying pinpoint JSON-path drift error & standalone HTML cassette timeline export');
    let driftErrText = '';
    try {
      await esm.withVcr({ cassettePath: migratedCassetteFile, mode: 'replay' }, async () => {
        await fetch('https://api.openai.com/v1/chat/completions', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            model: 'gpt-4o-mini',
            stream: true,
            messages: [{ role: 'user', content: 'CHANGED PROMPT CAUSING CI DRIFT' }],
          }),
        });
      });
    } catch (err) {
      driftErrText = err.message;
    }
    assert.ok(driftErrText.includes('body.messages[0].content'), `Expected pinpoint JSON path diff, got: ${driftErrText}`);

    const htmlTimelinePath = path.join(tmpDir, 'timeline.html');
    execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'dist/cli.js'), 'inspect', multiTurnCassette, '--html', htmlTimelinePath],
      { stdio: 'pipe' },
    );
    const timelineHtml = fs.readFileSync(htmlTimelinePath, 'utf8');
    assert.ok(timelineHtml.includes('AgentVCR Cassette Inspector'));
    assert.ok(timelineHtml.includes('check_inventory'));


    // 8. Live MCP 2025-11-25 Streamable HTTP VCR (Dynamic Mcp-Session-Id Remapping) + Cross-Language Node -> Python Replay!
    step('8/8 Verifying MCP 2025-11-25 Streamable HTTP Mcp-Session-Id remapping & Node->Python shared cassette replay');
    const mcpHttpUpstream = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (rpc.method === 'initialize') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Mcp-Session-Id': 'live-upstream-uuid-5511',
        });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id,
          result: { protocolVersion: '2025-11-25', serverInfo: { name: 'http-mcp', version: '1.0.0' } },
        }));
        return;
      }
      // Require upstream session id during live run!
      assert.equal(req.headers['mcp-session-id'], 'live-upstream-uuid-5511');
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Mcp-Session-Id': 'live-upstream-uuid-5511' });
      res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":50}}\n\n');
      res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { ok: true, secret: ['sk','live','STREAMABLE_HTTP_1234567890abcdef'].join('_') } })}\n\n`);
    });
    await new Promise((r) => mcpHttpUpstream.listen(0, '127.0.0.1', r));
    const mcpUpUrl = `http://127.0.0.1:${mcpHttpUpstream.address().port}/mcp`;
    const mcpHttpCas = path.join(tmpDir, 'cassettes', 'mcp-streamable-http.agentvcr.json');

    const httpVcrRec = new esm.McpStreamableHttpVcr({
      cassettePath: mcpHttpCas,
      mode: 'record',
      upstreamMcpUrl: mcpUpUrl,
    });
    const recEndpoint = (await httpVcrRec.start()).mcpEndpointUrl;

    const iRes1 = await fetch(recEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientInfo: { name: 'test' } } }),
    });
    const recSid = iRes1.headers.get('mcp-session-id');
    assert.equal(recSid, 'live-upstream-uuid-5511');
    const cRes1 = await fetch(recEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'Mcp-Session-Id': recSid },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'deploy' } }),
    });
    assert.ok((await cRes1.text()).includes('notifications/progress'));
    await httpVcrRec.stop();
    await new Promise((r) => mcpHttpUpstream.close(r)); // Kill upstream HTTP MCP server!

    // Replay with brand-new session ID and new request IDs
    const httpVcrRep = new esm.McpStreamableHttpVcr({
      cassettePath: mcpHttpCas,
      mode: 'replay',
    });
    const repEndpoint = (await httpVcrRep.start()).mcpEndpointUrl;
    const iRes2 = await fetch(repEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'initialize', params: { clientInfo: { name: 'test', version: '2.0' } } }),
    });
    const mintedReplaySid = iRes2.headers.get('mcp-session-id');
    assert.ok(mintedReplaySid && mintedReplaySid.startsWith('vcr-mcp-session-'));
    const cRes2 = await fetch(repEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream', 'Mcp-Session-Id': mintedReplaySid },
      body: JSON.stringify({ jsonrpc: '2.0', id: 88, method: 'tools/call', params: { name: 'deploy' } }),
    });
    const cTxt2 = await cRes2.text();
    assert.ok(cTxt2.includes('"id":88'));
    assert.ok(cTxt2.includes('<REDACTED:STRIPE_KEY>'));
    await httpVcrRep.stop();

    // Cross-Language Replay: Python `agentvcr.use_cassette` replaying the Node-migrated Polly.JS cassette directly without any proxy!
    const pyCrossOut = execFileSync(
      'python3',
      [
        '-c',
        `
import urllib.request
from agentvcr import use_cassette

with use_cassette(${JSON.stringify(migratedCassetteFile)}, mode="replay"):
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=b'{"messages":[{"content":"Migrated from Polly!","role":"user"}],"model":"gpt-4o-mini","stream":true}',
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        print(resp.read().decode("utf-8"))
`,
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, 'python') },
        encoding: 'utf8',
      },
    );
    assert.ok(pyCrossOut.includes('Polly migration works!'));

    process.stdout.write('\n=== ALL 8 AGENTVCR REAL-WORLD LIVE SCENARIOS PASSED 100% ===\n');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
