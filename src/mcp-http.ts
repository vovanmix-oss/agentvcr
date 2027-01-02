import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { existsSync } from 'node:fs';
import { basename } from 'node:path';
import {
  createEmptyCassette,
  loadCassetteFile,
  saveCassetteFile,
} from './http-interceptor.js';
import { computeMcpParamsHash } from './mcp-vcr.js';
import { CassetteScrubber, resolveSafeCassettePath } from './security.js';
import { parseSseEventsFromText } from './sse-stream.js';
import type {
  AgentVcrCassetteFile,
  McpJsonRpcMessage,
  RecordedMcpExchange,
  ScrubberOptions,
  VcrMode,
} from './types.js';

/**
 * MCP `2025-11-25` Streamable HTTP Transport VCR (`McpStreamableHttpServer`):
 *
 * Implements the official MCP `2025-11-25` Streamable HTTP transport specification:
 * - `POST /mcp` with `initialize` issues an `Mcp-Session-Id` response header.
 * - Subsequent `POST /mcp` requests carry `Mcp-Session-Id` (dynamically normalized across
 *   record vs replay runs so newly minted UUIDs never cause cache misses!) and support
 *   both `application/json` unary JSON-RPC responses and `text/event-stream` chunked
 *   server-notification + JSON-RPC response streams.
 * - `DELETE /mcp` cleanly terminates active sessions (`204 No Content`).
 */

export interface McpStreamableHttpVcrOptions {
  cassettePath: string;
  cassettesRootDir?: string;
  mode?: VcrMode;
  /** Upstream MCP Streamable HTTP endpoint URL (e.g. `http://127.0.0.1:3001/mcp`), required only when recording */
  upstreamMcpUrl?: string;
  host?: string;
  port?: number;
  streamSseResponses?: boolean;
  scrubber?: ScrubberOptions;
}

export class McpStreamableHttpVcr {
  readonly cassettePath: string;
  readonly mode: VcrMode;
  readonly host: string;
  readonly requestedPort: number;
  readonly scrubber: CassetteScrubber;
  readonly cassette: AgentVcrCassetteFile;
  private readonly options: McpStreamableHttpVcrOptions;
  private readonly shouldRecordLive: boolean;

  private server: Server | null = null;
  private boundPort = 0;
  private dirty = false;
  private upstreamSessionId: string | null = null;
  private readonly activeReplaySessions = new Set<string>();
  private readonly consumedIndices = new Set<number>();

  constructor(options: McpStreamableHttpVcrOptions) {
    this.cassettePath = resolveSafeCassettePath(
      options.cassettePath,
      options.cassettesRootDir,
    );
    const envMode = process.env.AGENTVCR_MODE as VcrMode | undefined;
    const defaultMode: VcrMode =
      envMode ?? (process.env.CI === 'true' || process.env.CI === '1' ? 'replay' : 'auto');
    this.mode = options.mode ?? defaultMode;
    this.host = options.host ?? '127.0.0.1';
    this.requestedPort = options.port ?? 0;
    this.scrubber = new CassetteScrubber(options.scrubber);
    this.options = options;

    const exists = existsSync(this.cassettePath);
    this.shouldRecordLive =
      this.mode === 'record' ||
      this.mode === 'passthrough' ||
      ((this.mode === 'auto' || this.mode === 'update-missing') && !exists);

    if (this.mode === 'record' || !exists) {
      this.cassette = createEmptyCassette(
        basename(this.cassettePath).replace(/\.agentvcr\.json$|\.json$/i, ''),
      );
      if (this.mode === 'record') this.dirty = true;
    } else {
      this.cassette = loadCassetteFile(this.cassettePath);
    }
  }

  get port(): number {
    return this.boundPort;
  }

  get mcpEndpointUrl(): string {
    return `http://${this.host}:${this.boundPort}/mcp`;
  }

  async start(): Promise<{ port: number; mcpEndpointUrl: string }> {
    if (this.server) {
      return { port: this.boundPort, mcpEndpointUrl: this.mcpEndpointUrl };
    }
    const srv = createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });
    await new Promise<void>((resolveListen, rejectListen) => {
      srv.once('error', rejectListen);
      srv.listen(this.requestedPort, this.host, () => {
        srv.removeListener('error', rejectListen);
        this.boundPort = (srv.address() as AddressInfo).port;
        resolveListen();
      });
    });
    this.server = srv;
    return { port: this.boundPort, mcpEndpointUrl: this.mcpEndpointUrl };
  }

  async stop(): Promise<void> {
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((r) => srv.close(() => r()));
    }
    if (this.dirty) {
      saveCassetteFile(this.cassettePath, this.cassette, { touchUpdatedAt: true });
      this.dirty = false;
    }
  }

  private findReplayExchange(method: string, paramsHash: string): RecordedMcpExchange | null {
    for (let i = 0; i < this.cassette.mcpExchanges.length; i++) {
      const ex = this.cassette.mcpExchanges[i]!;
      if (
        ex.method === method &&
        ex.canonicalParamsHash === paramsHash &&
        !this.consumedIndices.has(i)
      ) {
        this.consumedIndices.add(i);
        return ex;
      }
    }
    for (let i = 0; i < this.cassette.mcpExchanges.length; i++) {
      const ex = this.cassette.mcpExchanges[i]!;
      if (ex.method === method && ex.canonicalParamsHash === paramsHash) {
        return ex;
      }
    }
    return null;
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      if (req.method === 'DELETE') {
        const sid = String(req.headers['mcp-session-id'] ?? '');
        if (sid) this.activeReplaySessions.delete(sid);
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.method === 'GET') {
        // Optional Streamable HTTP server-push SSE channel
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        res.end();
        return;
      }

      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Method not allowed' }));
        return;
      }

      const chunks: Buffer[] = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c as Uint8Array));
      }
      let msg: McpJsonRpcMessage;
      try {
        const parsedBody: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
          throw new SyntaxError('JSON-RPC body must be a JSON object');
        }
        msg = parsedBody as McpJsonRpcMessage;
      } catch (parseErr) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32700,
              message: `Parse error: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
            },
          }),
        );
        return;
      }
      const method = msg.method ?? 'unknown';
      const { canonicalParams, hash } = computeMcpParamsHash(method, msg.params);
      const acceptsSse = String(req.headers.accept ?? '').includes('text/event-stream');

      if (!this.shouldRecordLive || this.mode === 'update-missing') {
        const hit = this.findReplayExchange(method, hash);
        if (hit) {
          const outHeaders: Record<string, string> = {};
          if (method === 'initialize') {
            const mintedSid = `vcr-mcp-session-${this.activeReplaySessions.size + 1}`;
            this.activeReplaySessions.add(mintedSid);
            outHeaders['Mcp-Session-Id'] = mintedSid;
          } else if (req.headers['mcp-session-id']) {
            outHeaders['Mcp-Session-Id'] = String(req.headers['mcp-session-id']);
          }

          if (msg.id === undefined || msg.id === null) {
            res.writeHead(202, outHeaders);
            res.end();
            return;
          }

          const replayedResp: McpJsonRpcMessage = {
            ...(hit.response ?? { jsonrpc: '2.0', id: msg.id, result: {} }),
            id: msg.id,
          };

          if (
            (this.options.streamSseResponses || hit.notifications.length > 0) &&
            acceptsSse
          ) {
            res.writeHead(200, {
              ...outHeaders,
              'Content-Type': 'text/event-stream',
              'Cache-Control': 'no-cache',
            });
            for (const notif of hit.notifications) {
              res.write(`event: message\ndata: ${JSON.stringify(notif.message)}\n\n`);
            }
            res.end(`event: message\ndata: ${JSON.stringify(replayedResp)}\n\n`);
            return;
          }

          const bodyBytes = Buffer.from(JSON.stringify(replayedResp), 'utf8');
          res.writeHead(200, {
            ...outHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': String(bodyBytes.length),
          });
          res.end(bodyBytes);
          return;
        }

        if (!this.shouldRecordLive) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id ?? null,
              error: {
                code: -32004,
                message: `[AgentVCR] MCP Streamable HTTP replay miss for "${method}" (${hash.slice(0, 12)})`,
              },
            }),
          );
          return;
        }
      }

      // Forward live to upstream MCP Streamable HTTP endpoint
      if (!this.options.upstreamMcpUrl) {
        throw new Error('upstreamMcpUrl is required when recording MCP Streamable HTTP');
      }
      const startedAt = performance.now();
      const forwardHeaders: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      };
      if (this.upstreamSessionId) {
        forwardHeaders['Mcp-Session-Id'] = this.upstreamSessionId;
      }

      const upRes = await fetch(this.options.upstreamMcpUrl, {
        method: 'POST',
        headers: forwardHeaders,
        body: JSON.stringify(msg),
      });
      const durationMs = Math.round((performance.now() - startedAt) * 100) / 100;

      const upSid = upRes.headers.get('mcp-session-id');
      if (upSid) {
        this.upstreamSessionId = upSid;
      }

      const ct = (upRes.headers.get('content-type') ?? '').toLowerCase();
      const notifications: RecordedMcpExchange['notifications'] = [];
      let rpcResp: McpJsonRpcMessage | null = null;

      if (upRes.status === 202 || msg.id === undefined || msg.id === null) {
        await upRes.text();
      } else if (ct.includes('text/event-stream')) {
        const rawSse = await upRes.text();
        for (const ev of parseSseEventsFromText(rawSse)) {
          const payload = ev.data.trim();
          if (!payload || payload === '[DONE]') continue;
          let parsed: McpJsonRpcMessage;
          try {
            parsed = JSON.parse(payload) as McpJsonRpcMessage;
          } catch {
            continue;
          }
          if (parsed.id !== undefined && parsed.id !== null) {
            rpcResp = parsed;
          } else {
            notifications.push({
              offsetMs: 0,
              message: this.scrubber.scrubJsonValue(parsed),
            });
          }
        }
      } else {
        const text = await upRes.text();
        if (text.trim()) {
          rpcResp = JSON.parse(text) as McpJsonRpcMessage;
        }
      }

      if (this.mode !== 'passthrough') {
        this.cassette.mcpExchanges.push({
          id: `mcp_${String(this.cassette.mcpExchanges.length + 1).padStart(3, '0')}`,
          recordedAt: new Date().toISOString(),
          transport: 'streamable-http',
          method,
          canonicalParamsHash: hash,
          canonicalParams: this.scrubber.scrubJsonValue(canonicalParams),
          request: this.scrubber.scrubJsonValue(msg),
          notifications,
          response: rpcResp ? this.scrubber.scrubJsonValue(rpcResp) : null,
          durationMs,
        });
        this.dirty = true;
      }

      const outHdrs: Record<string, string> = {};
      if (this.upstreamSessionId) {
        outHdrs['Mcp-Session-Id'] = this.upstreamSessionId;
      }

      if (!rpcResp) {
        res.writeHead(202, outHdrs);
        res.end();
        return;
      }

      if (ct.includes('text/event-stream') && acceptsSse) {
        res.writeHead(200, { ...outHdrs, 'Content-Type': 'text/event-stream' });
        for (const n of notifications) {
          res.write(`event: message\ndata: ${JSON.stringify(n.message)}\n\n`);
        }
        res.end(`event: message\ndata: ${JSON.stringify(rpcResp)}\n\n`);
        return;
      }

      const buf = Buffer.from(JSON.stringify(rpcResp), 'utf8');
      res.writeHead(200, {
        ...outHdrs,
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(buf.length),
      });
      res.end(buf);
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  }
}
