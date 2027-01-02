import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { basename } from 'node:path';
import { createInterface } from 'node:readline';
import {
  createEmptyCassette,
  loadCassetteFile,
  saveCassetteFile,
} from './http-interceptor.js';
import { CassetteScrubber, resolveSafeCassettePath } from './security.js';
import type {
  AgentVcrCassetteFile,
  McpJsonRpcMessage,
  RecordedMcpExchange,
  ScrubberOptions,
  VcrMode,
} from './types.js';

/**
 * First-Class Model Context Protocol (`2025-11-25`) `stdio` & Streamable HTTP VCR:
 *
 * 1. `McpStdioVcr`:
 *    - In `'record'` (or `'auto'` when cassette is missing): spawns the real MCP `stdio`
 *      server command, transparently proxies JSON-RPC 2.0 requests/notifications/responses,
 *      captures interleaved server notifications (`notifications/message`, `notifications/progress`),
 *      scrubs credentials in tool params/outputs, and writes `.agentvcr.json`.
 *    - In `'replay'` (or `'auto'` when cassette exists): serves deterministic JSON-RPC 2.0
 *      responses in <1ms WITHOUT spawning the real MCP server, dynamically remapping the
 *      caller's live JSON-RPC `id` onto the recorded response!
 * 2. `runMcpStdioReplayServer`:
 *    - Runs directly over `process.stdin` / `process.stdout` (`npx agentvcr mcp-replay --cassette ...`)
 *      so any MCP client (`Claude Desktop`, `Claude Code`, `@modelcontextprotocol/sdk`
 *      `StdioClientTransport`, `Cursor`, `Vitest`) can point its `command` directly at
 *      `agentvcr` in CI with zero code changes!
 */

function rpcIdKey(id: string | number): string {
  return `${typeof id}:${String(id)}`;
}

function stableSortParams(val: unknown): unknown {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(stableSortParams);
  const rec = val as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(rec).sort()) {
    if (rec[k] !== undefined) {
      Object.defineProperty(out, k, {
        value: stableSortParams(rec[k]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return out;
}

export function computeMcpParamsHash(method: string, params: unknown): {
  canonicalParams: unknown;
  hash: string;
} {
  // For `initialize`, strip volatile clientInfo & protocolVersion handshake metadata so SDK upgrades & cross-client replay match cleanly while preserving capabilities
  let normalizedInput = params;
  if (method === 'initialize' && params && typeof params === 'object' && !Array.isArray(params)) {
    const clone = { ...(params as Record<string, unknown>) };
    delete clone.clientInfo;
    delete clone.protocolVersion;
    normalizedInput = clone;
  }
  const canonicalParams = stableSortParams(normalizedInput ?? {});
  const hash = createHash('sha256')
    .update(`${method}::${JSON.stringify(canonicalParams)}`)
    .digest('hex');
  return { canonicalParams, hash };
}

export interface McpStdioVcrOptions {
  cassettePath: string;
  cassettesRootDir?: string;
  mode?: VcrMode;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  scrubber?: ScrubberOptions;
  onNotification?: (msg: McpJsonRpcMessage) => void;
}

export class McpStdioVcr {
  readonly cassettePath: string;
  readonly mode: VcrMode;
  readonly scrubber: CassetteScrubber;
  readonly cassette: AgentVcrCassetteFile;
  private readonly options: McpStdioVcrOptions;
  private readonly shouldRecordLive: boolean;

  private child: ChildProcessWithoutNullStreams | null = null;
  private childSpawnError: Error | null = null;
  private dirty = false;
  private readonly consumedExchangeIndices = new Set<number>();

  private readonly inflightLive = new Map<
    string,
    {
      startedAt: number;
      request: McpJsonRpcMessage;
      canonicalParams: unknown;
      canonicalParamsHash: string;
      bufferedNotifications: Array<{ offsetMs: number; message: McpJsonRpcMessage }>;
      resolve: (resp: McpJsonRpcMessage) => void;
      reject: (err: Error) => void;
    }
  >();
  private latestActiveReqKey: string | null = null;

  constructor(options: McpStdioVcrOptions) {
    this.cassettePath = resolveSafeCassettePath(
      options.cassettePath,
      options.cassettesRootDir,
    );
    const envMode = process.env.AGENTVCR_MODE as VcrMode | undefined;
    const defaultMode: VcrMode =
      envMode ?? (process.env.CI === 'true' || process.env.CI === '1' ? 'replay' : 'auto');
    this.mode = options.mode ?? defaultMode;
    this.scrubber = new CassetteScrubber(options.scrubber);
    this.options = options;

    const fileExists = existsSync(this.cassettePath);
    this.shouldRecordLive =
      this.mode === 'record' ||
      this.mode === 'passthrough' ||
      ((this.mode === 'auto' || this.mode === 'update-missing') && !fileExists);

    if (this.mode === 'record' || !fileExists) {
      this.cassette = createEmptyCassette(
        basename(this.cassettePath).replace(/\.agentvcr\.json$|\.json$/i, ''),
      );
      if (this.mode === 'record') this.dirty = true;
    } else {
      this.cassette = loadCassetteFile(this.cassettePath);
    }
  }

  get isReplayingOffline(): boolean {
    return !this.shouldRecordLive;
  }

  async start(): Promise<void> {
    if (!this.shouldRecordLive) {
      return;
    }
    if (!this.options.command) {
      throw new Error(
        `[AgentVCR] MCP stdio live recording requires \`command\` (cassette not found at ${this.cassettePath})`,
      );
    }

    this.childSpawnError = null;
    const proc = spawn(this.options.command, this.options.args ?? [], {
      cwd: this.options.cwd,
      env: { ...process.env, ...this.options.env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child = proc;
    // Drain stderr continuously so verbose MCP servers never deadlock on 64KB OS pipe buffers
    proc.stderr.resume();

    proc.on('error', (err) => {
      this.childSpawnError = err;
      if (this.child === proc) {
        this.child = null;
      }
      for (const [, waiter] of this.inflightLive) {
        waiter.reject(err);
      }
      this.inflightLive.clear();
    });

    await new Promise<void>((resolveSpawn, rejectSpawn) => {
      const onSpawn = () => {
        proc.removeListener('error', onErr);
        resolveSpawn();
      };
      const onErr = (err: Error) => {
        proc.removeListener('spawn', onSpawn);
        rejectSpawn(err);
      };
      proc.once('spawn', onSpawn);
      proc.once('error', onErr);
    });

    const rl = createInterface({ input: proc.stdout });
    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg: McpJsonRpcMessage;
      try {
        msg = JSON.parse(trimmed) as McpJsonRpcMessage;
      } catch {
        return;
      }

      // Server notification (no `id` or `method` present without matching request id)
      if (msg.id === undefined || msg.id === null) {
        this.options.onNotification?.(msg);
        if (this.latestActiveReqKey) {
          const active = this.inflightLive.get(this.latestActiveReqKey);
          if (active) {
            active.bufferedNotifications.push({
              offsetMs: Math.round((performance.now() - active.startedAt) * 100) / 100,
              message: this.scrubber.scrubJsonValue(msg),
            });
          }
        }
        return;
      }

      const key = rpcIdKey(msg.id);
      const pending = this.inflightLive.get(key);
      if (!pending) return;
      this.inflightLive.delete(key);
      if (this.latestActiveReqKey === key) {
        this.latestActiveReqKey = null;
      }

      const durationMs = Math.round((performance.now() - pending.startedAt) * 100) / 100;
      if (this.mode !== 'passthrough') {
        const exchange: RecordedMcpExchange = {
          id: `mcp_${String(this.cassette.mcpExchanges.length + 1).padStart(3, '0')}`,
          recordedAt: new Date().toISOString(),
          transport: 'stdio',
          method: pending.request.method ?? 'unknown',
          canonicalParamsHash: pending.canonicalParamsHash,
          canonicalParams: this.scrubber.scrubJsonValue(pending.canonicalParams),
          request: this.scrubber.scrubJsonValue(pending.request),
          notifications: pending.bufferedNotifications,
          response: this.scrubber.scrubJsonValue(msg),
          durationMs,
        };
        this.cassette.mcpExchanges.push(exchange);
        this.dirty = true;
      }
      pending.resolve(msg);
    });

    proc.on('exit', (code) => {
      for (const [, waiter] of this.inflightLive) {
        waiter.reject(new Error(`MCP stdio server exited prematurely with code ${code}`));
      }
      this.inflightLive.clear();
    });
  }

  /**
   * Sends a JSON-RPC 2.0 request (`initialize`, `tools/list`, `tools/call`, `resources/read`, etc.)
   * and returns the server's JSON-RPC response (either from live child process or deterministic cassette).
   */
  async request(
    method: string,
    params?: unknown,
    explicitId?: string | number,
  ): Promise<McpJsonRpcMessage> {
    const reqId = explicitId ?? this.cassette.mcpExchanges.length + this.consumedExchangeIndices.size + 1;
    const msg: McpJsonRpcMessage = {
      jsonrpc: '2.0',
      id: reqId,
      method,
      ...(params !== undefined ? { params } : {}),
    };
    return this.sendMessage(msg) as Promise<McpJsonRpcMessage>;
  }

  /**
   * Sends a client notification (such as `notifications/initialized`).
   */
  async notify(method: string, params?: unknown): Promise<void> {
    const msg: McpJsonRpcMessage = {
      jsonrpc: '2.0',
      method,
      ...(params !== undefined ? { params } : {}),
    };
    await this.sendMessage(msg);
  }

  async sendMessage(msg: McpJsonRpcMessage): Promise<McpJsonRpcMessage | null> {
    const method = msg.method ?? 'unknown';
    const { canonicalParams, hash } = computeMcpParamsHash(method, msg.params);

    const tryReplay =
      !this.shouldRecordLive || this.mode === 'update-missing';

    if (tryReplay) {
      const hit = this.findMatchingMcpExchange(method, hash);
      if (hit) {
        for (const notif of hit.notifications) {
          this.options.onNotification?.(notif.message);
        }
        if (msg.id === undefined || msg.id === null) {
          return null;
        }
        const recordedResp = hit.response ?? {
          jsonrpc: '2.0',
          id: msg.id,
          result: {},
        };
        // Remap recorded JSON-RPC id to caller's live request id!
        return {
          ...recordedResp,
          id: msg.id,
        };
      }

      if (!this.shouldRecordLive && this.mode !== 'update-missing') {
        const available = this.cassette.mcpExchanges
          .map((e) => `${e.id}:${e.method}`)
          .join(', ');
        throw new Error(
          `[AgentVCR] MCP replay miss for method "${method}" (paramsHash=${hash.slice(0, 12)}) in ${this.cassettePath}. Recorded exchanges: [${available}]`,
        );
      }
    }

    // Live stdio child execution
    if (!this.child) {
      await this.start();
    }
    if (!this.child) {
      throw new Error('[AgentVCR] MCP child process is not running');
    }

    if (msg.id === undefined || msg.id === null) {
      this.child.stdin.write(JSON.stringify(msg) + '\n');
      if (this.mode !== 'passthrough') {
        this.cassette.mcpExchanges.push({
          id: `mcp_${String(this.cassette.mcpExchanges.length + 1).padStart(3, '0')}`,
          recordedAt: new Date().toISOString(),
          transport: 'stdio',
          method,
          canonicalParamsHash: hash,
          canonicalParams: this.scrubber.scrubJsonValue(canonicalParams),
          request: this.scrubber.scrubJsonValue(msg),
          notifications: [],
          response: null,
          durationMs: 0,
        });
        this.dirty = true;
      }
      return null;
    }

    if (this.childSpawnError) {
      throw this.childSpawnError;
    }
    const idKey = rpcIdKey(msg.id);
    return new Promise<McpJsonRpcMessage>((resolveResp, rejectResp) => {
      this.inflightLive.set(idKey, {
        startedAt: performance.now(),
        request: msg,
        canonicalParams,
        canonicalParamsHash: hash,
        bufferedNotifications: [],
        resolve: resolveResp,
        reject: rejectResp,
      });
      this.latestActiveReqKey = idKey;
      this.child!.stdin.write(JSON.stringify(msg) + '\n');
    });
  }

  private findMatchingMcpExchange(
    method: string,
    paramsHash: string,
  ): RecordedMcpExchange | null {
    for (let i = 0; i < this.cassette.mcpExchanges.length; i++) {
      const ex = this.cassette.mcpExchanges[i]!;
      if (
        ex.method === method &&
        ex.canonicalParamsHash === paramsHash &&
        !this.consumedExchangeIndices.has(i)
      ) {
        this.consumedExchangeIndices.add(i);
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

  async stop(): Promise<void> {
    if (this.child) {
      const proc = this.child;
      this.child = null;
      try {
        proc.stdin.end();
      } catch {}
      proc.kill('SIGTERM');
      await new Promise<void>((r) => {
        const t = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {}
          r();
        }, 500);
        proc.once('close', () => {
          clearTimeout(t);
          r();
        });
      });
    }

    if (this.dirty) {
      saveCassetteFile(this.cassettePath, this.cassette, { touchUpdatedAt: true });
      this.dirty = false;
    }
  }
}

/**
 * Drop-in standalone MCP `stdio` replay server (`npx agentvcr mcp-replay --cassette <file>`).
 * Any MCP client (`StdioClientTransport`, Claude Code `.mcp.json`, Vitest) can launch this
 * command directly and receive deterministic JSON-RPC 2.0 responses over stdin/stdout!
 */
export async function runMcpStdioReplayServer(
  cassettePath: string,
  io?: { input?: NodeJS.ReadableStream; output?: Pick<NodeJS.WritableStream, 'write'> },
): Promise<number> {
  const input = io?.input ?? process.stdin;
  const output = io?.output ?? process.stdout;
  const vcr = new McpStdioVcr({
    cassettePath,
    mode: 'replay',
    onNotification: (notif) => {
      output.write(JSON.stringify(notif) + '\n');
    },
  });

  const rl = createInterface({ input, terminal: false });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg: McpJsonRpcMessage;
    try {
      msg = JSON.parse(trimmed) as McpJsonRpcMessage;
    } catch {
      continue;
    }
    try {
      const resp = await vcr.sendMessage(msg);
      if (resp) {
        output.write(JSON.stringify(resp) + '\n');
      }
    } catch (err) {
      if (msg.id !== undefined && msg.id !== null) {
        const errResp: McpJsonRpcMessage = {
          jsonrpc: '2.0',
          id: msg.id,
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : String(err),
          },
        };
        output.write(JSON.stringify(errResp) + '\n');
      }
    }
  }

  await vcr.stop();
  return 0;
}
