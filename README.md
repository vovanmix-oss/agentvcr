# AgentVCR

**Deterministic Streaming SSE, Multi-Provider LLM Semantic Canonicalizer, MCP `2025-11-25` (`stdio` & Streamable HTTP) VCR, and `CVE-2026-19897`-safe Polly.JS `.har` Migrator for Node.js, Vitest, Jest, and Reverse-Proxy CI.**

Classic HTTP record/replay tools (`Netflix/pollyjs`, abandoned since May 2025 and affected by `CVE-2026-19897`, or `nock`) break on modern AI agents:
1. Chunked `text/event-stream` responses collapse into opaque concatenated strings without inter-chunk timing or readable Git diffs.
2. Ephemeral headers (`x-stainless-*`, `x-request-id`, `traceparent`), dynamic timestamps, and multi-turn synthetic tool-call IDs (`call_abc123`, `toolu_01XYZ`) cause constant false-negative cache misses on Turn 2+ of agent loops.
3. Secrets split across TCP chunk boundaries leak into committed cassettes, and **Model Context Protocol (`MCP`)** `stdio` child-process tool servers bypass HTTP interceptors altogether.

`agentvcr` records live LLM and MCP interactions once, scrubs secrets across chunk boundaries, reconstructs human-readable assistant messages and tool calls inside `.agentvcr.json` for clean code review, and replays entire multi-turn streaming agent & MCP test suites offline in milliseconds at **$0 API cost**.

## Quickstart

### 1. Vitest / Jest / Node `withVcr` (`fetch` + `node:http`/`https`)

```ts
import { withVcr } from 'agentvcr';
import { expect, test } from 'vitest';

test('refund agent streams tool calls deterministically', async () => {
  await withVcr('refund-agent-happy-path', async () => {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY ?? 'replay-key',
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        stream: true,
        max_tokens: 512,
        messages: [{ role: 'user', content: 'Check refund eligibility for ORD-42' }],
      }),
    });
    expect(res.status).toBe(200);
  });
});
```

- Locally (`CI` unset): defaults to `mode: 'auto'` (records if missing, replays if present).
- In CI (`CI=true`): defaults to strict `mode: 'replay'` (blocks live outbound calls and prints **pinpoint JSON-path drift diffs** against the closest recorded interaction on cache miss).

### 2. Record & Replay MCP `2025-11-25` `stdio` Tool Servers

```ts
import { McpStdioVcr } from 'agentvcr';

const mcp = new McpStdioVcr({
  cassettePath: 'cassettes/github-mcp.agentvcr.json',
  command: 'npx',
  args: ['-y', '@modelcontextprotocol/server-github'],
});
await mcp.start();

const tools = await mcp.request('tools/list', {});
await mcp.stop();
```

Or drop `agentvcr mcp-replay` straight into `.mcp.json` / `StdioClientTransport` in CI with zero code changes:

```bash
npx agentvcr mcp-replay --cassette cassettes/github-mcp.agentvcr.json
```

### 3. Language-Agnostic Reverse Proxy for Python, Go, or Rust Agents

```bash
npx agentvcr proxy --target https://api.openai.com --cassette cassettes/e2e.agentvcr.json --port 8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
pytest tests/
```

### 4. 1-Command Migration from `Netflix/pollyjs` (`.har`)

```bash
npx agentvcr migrate-polly ./__recordings__ --out ./cassettes
```

Automatically blocks `CVE-2026-19897` path-traversal `_recordingName` payloads, redacts plaintext API keys and cookies left in historical HAR files, and reconstructs SSE stream frames.

### 5. GitHub Action Secret & Hygiene Gate

```yaml
- uses: vovanmix-oss/agentvcr@v1
  with:
    cassettes-dir: cassettes
    fail-on-secrets: 'true'
```

## Real-World Multi-Process Verification (`npm run test:e2e`)

Every commit executes `scripts/real-scenarios-e2e.mjs` and `python/tests/test_agentvcr_py.py` across 8 live multi-process scenarios:
1. Dual CommonJS `require()` and ESM SDK export parity.
2. Live 2-turn streaming Anthropic SSE (`fetch`) + OpenAI SSE (`node:http.request`) recording, server shutdown, cross-TCP-chunk secret scrubbing, and offline replay under drifted tool-call IDs and timestamps.
3. Live child-process MCP `2025-11-25` `stdio` server recording, server deletion, and standalone `agentvcr mcp-replay` subprocess verification.
4. Language-agnostic `AgentVcrProxyServer` recording and replaying chunked SSE for a real Python 3 client process.
5. `Netflix/pollyjs` `.har` directory migration + live `CVE-2026-19897` path-traversal exploit blocking.
6. Secret-leak gating via the bundled GitHub Action (`action/cli.mjs verify --fail-on-secrets`).
7. Pinpoint JSON-path drift diff diagnostics and standalone HTML timeline export.
8. MCP `2025-11-25` Streamable HTTP `Mcp-Session-Id` remapping and cross-language Node -> Python `.agentvcr.json` v1 cassette replay.

```bash
npm run build && npm run test:e2e && npm run test:py
```

## License

MIT
