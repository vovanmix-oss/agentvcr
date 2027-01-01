# AgentVCR Architecture

1. **Dual-Layer HTTP/SSE Interception (`src/http-interceptor.ts`, `src/sse-stream.ts`):**
   - Hooks both `globalThis.fetch` and Node `http.request` / `https.request` (`ClientRequest` + `PassThrough`-backed `IncomingMessage`), plus exposes `AgentVcrProxyServer` for non-JS runtimes.
   - Tees live `ReadableStream<Uint8Array>` streams with `TextDecoder({ stream: true })`, recording inter-chunk millisecond deltas and reconstructing OpenAI, Anthropic, and Gemini deltas into human-readable `reconstructed` summaries.
2. **Semantic Request Canonicalizer & Drift Engine (`src/canonicalizer.ts`):**
   - Strips volatile SDK headers and metadata, sorts JSON keys recursively, and alpha-renames ephemeral multi-turn tool-call IDs (`call_*`, `toolu_*` -> `$TOOL_CALL_0`, `$TOOL_CALL_1`) so multi-turn agent loops match deterministically.
   - On strict CI cache misses, ranks recorded interactions by structural + Jaccard similarity and reports exact JSON field diffs.
3. **MCP `2025-11-25` `stdio` & JSON-RPC VCR (`src/mcp-vcr.ts`):**
   - Proxies child-process `stdin`/`stdout` JSON-RPC 2.0 frames during recording, captures interleaved server notifications, hashes canonicalized `method + params`, and dynamically remaps live request `id`s during zero-process offline replay or standalone `agentvcr mcp-replay`.
4. **Security & Polly.JS Migration (`src/security.ts`, `src/polly-migrator.ts`):**
   - Enforces `realpathSync` root containment and slug sanitization (`CVE-2026-19897` defense), and reassembles chunked streams prior to secret redaction so tokens split across packet boundaries never reach disk.
