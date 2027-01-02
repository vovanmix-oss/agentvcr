# AgentVCR

**Deterministic Streaming SSE, Multi-Provider LLM Semantic Canonicalizer, MCP `2025-11-25` (`stdio` & Streamable HTTP) VCR, and `CVE-2026-19897`-safe Polly.JS `.har` Migrator for Node.js, Vitest, Jest, Python, and Reverse-Proxy CI.**

Classic HTTP record/replay tools (`Netflix/pollyjs`, abandoned since May 2025 and affected by `CVE-2026-19897`, or `nock`) break on modern AI agents:
1. Chunked `text/event-stream` responses collapse into opaque concatenated strings without inter-chunk timing or readable Git diffs.
2. Ephemeral headers (`x-stainless-*`, `x-request-id`, `traceparent`), dynamic timestamps, and multi-turn synthetic tool-call IDs (`call_abc123`, `toolu_01XYZ`) cause constant false-negative cache misses on Turn 2+ of agent loops.
3. Secrets split across TCP chunk boundaries leak into committed cassettes, and **Model Context Protocol (`MCP`)** `stdio` child-process tool servers bypass HTTP interceptors altogether.

`agentvcr` records live LLM and MCP interactions once, scrubs secrets across chunk boundaries along newline and UTF-16 surrogate-safe boundaries, reconstructs human-readable assistant messages and tool calls inside `.agentvcr.json` for clean code review, shares identical SHA-256 canonical request hashes across **Node.js and Python**, and replays entire multi-turn streaming agent & MCP test suites offline in milliseconds at **$0 API cost**.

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

### 2. Record & Replay MCP `2025-11-25` `stdio` & Streamable HTTP Tool Servers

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

Or drop `agentvcr mcp-replay` straight into `.mcp.json` / `@modelcontextprotocol/sdk` `StdioClientTransport` in CI with zero code changes:

```bash
npx agentvcr mcp-replay --cassette cassettes/github-mcp.agentvcr.json
```

### 3. Language-Agnostic Reverse Proxy & Native Python SDK

```bash
npx agentvcr proxy --target https://api.openai.com --cassette cassettes/e2e.agentvcr.json --port 8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
pytest tests/
```

Or use the zero-dependency Python SDK (`python/agentvcr`) sharing `.agentvcr.json` v1 files directly with Node:

```python
import urllib.request
from agentvcr import use_cassette

with use_cassette("cassettes/e2e.agentvcr.json", mode="replay"):
    with urllib.request.urlopen("https://api.openai.com/v1/models") as resp:
        print(resp.read().decode("utf-8"))
```

### 4. 1-Command Migration from `Netflix/pollyjs` (`.har`)

```bash
npx agentvcr migrate-polly ./__recordings__ -o ./cassettes
```

Automatically blocks `CVE-2026-19897` path-traversal `_recordingName` payloads and symlink escapes, redacts plaintext API keys and cookies left in historical HAR files, and reconstructs SSE stream frames.

### 5. GitHub Action Secret & Hygiene Gate

```yaml
- uses: vovanmix-oss/agentvcr@v1
  with:
    cassettes-dir: cassettes
    fail-on-secrets: 'true'
```

## Verification Suite (`npm run test:coverage`, `npm run verify:wild`, `npm run test:e2e`, `npm run test:py`)

Every commit verifies:
- **Per-file `>= 85%` line & `>= 75%` branch coverage** across TypeScript (`vitest --coverage`) and Python (`pytest --cov`).
- **Official `@modelcontextprotocol/sdk` live interop** (`Client` + `StdioClientTransport` + `StreamableHTTPClientTransport` against `McpServer`) and **`fast-check` + `hypothesis` cross-language SHA-256 differential property fuzzing**.
- **36-cassette wild corpus (`npm run verify:wild`)** covering OpenAI Chat/Responses/Embeddings, Anthropic extended thinking & prompt caching, Gemini SSE, Ollama NDJSON, 204/304/binary streams, MCP `2025-11-25` notifications & errors, and Polly.JS HAR adversarial payloads.
- **8 live multi-process E2E scenarios (`npm run test:e2e`)**.

```bash
npm run build && npm run test:coverage && npm run test:py && npm run test:e2e && npm run verify:wild
```

## License

MIT
