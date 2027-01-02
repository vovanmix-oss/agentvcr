import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http, {
  createServer,
  type ClientRequest,
  type IncomingMessage,
  type RequestOptions,
  type Server,
  type ServerResponse,
} from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { basename, dirname } from 'node:path';
import { PassThrough } from 'node:stream';
import {
  computeRequestFingerprint,
  formatDriftErrorMessage,
} from './canonicalizer.js';
import {
  CassetteScrubber,
  resolveSafeCassettePath,
} from './security.js';
import {
  computeReplayDelayMs,
  createReplayedWebStream,
  isStreamingContentType,
  reconstructStreamSummary,
  teeAndCaptureWebStream,
} from './sse-stream.js';
import type {
  AgentVcrCassetteFile,
  AgentVcrSessionOptions,
  RecordedHttpInteraction,
  ReplayPacing,
  StreamChunkFrame,
  VcrMode,
} from './types.js';

/**
 * Dual-Layer Network VCR Session (`AgentVcrSession`) + Local HTTP/SSE Reverse Proxy
 * (`AgentVcrProxyServer`):
 *
 * 1. Intercepts `globalThis.fetch` (used by `openai`, `@anthropic-ai/sdk`, `@google/genai`,
 *    Vercel AI SDK, LangChain.js).
 * 2. Intercepts Node `http.request` / `http.get` / `https.request` / `https.get` (used by
 *    `axios`, `got`, `superagent`, legacy enterprise wrappers) by routing through the same
 *    canonical cassette engine and emitting genuine `IncomingMessage`-compatible chunked
 *    streams!
 * 3. Handles MCP `2025-11-25` Streamable HTTP `Mcp-Session-Id` header issuance & remapping
 *    transparently across multi-step sessions.
 */

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

function isBinaryContentType(contentType: string): boolean {
  const lower = contentType.toLowerCase();
  return (
    lower.includes('octet-stream') ||
    lower.includes('image/') ||
    lower.includes('audio/') ||
    lower.includes('video/') ||
    lower.includes('protobuf') ||
    lower.includes('application/pdf') ||
    lower.includes('application/zip')
  );
}

export function createEmptyCassette(name: string): AgentVcrCassetteFile {
  const now = new Date().toISOString();
  return {
    schemaVersion: 'agentvcr/v1',
    name,
    createdAt: now,
    updatedAt: now,
    httpInteractions: [],
    mcpExchanges: [],
  };
}

export function loadCassetteFile(filePath: string): AgentVcrCassetteFile {
  const raw = readFileSync(filePath, 'utf8');
  const parsed = JSON.parse(raw) as AgentVcrCassetteFile;
  if (parsed.schemaVersion !== 'agentvcr/v1') {
    throw new Error(`Unsupported AgentVCR cassette schemaVersion in ${filePath}`);
  }
  parsed.httpInteractions = parsed.httpInteractions ?? [];
  parsed.mcpExchanges = parsed.mcpExchanges ?? [];
  return parsed;
}

export function saveCassetteFile(
  filePath: string,
  cassette: AgentVcrCassetteFile,
  options?: { touchUpdatedAt?: boolean },
): void {
  mkdirSync(dirname(filePath), { recursive: true });
  if (options?.touchUpdatedAt || !cassette.updatedAt) {
    cassette.updatedAt = new Date().toISOString();
  }
  writeFileSync(filePath, JSON.stringify(cassette, null, 2) + '\n', 'utf8');
}

type FetchHeadersLike = NonNullable<RequestInit['headers']> | http.OutgoingHttpHeaders | readonly string[];
function headersToRecord(headers?: FetchHeadersLike): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((val, key) => {
      out[key.toLowerCase()] = val;
    });
    return out;
  }
  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item) && item.length >= 2) {
        const k = String(item[0]).toLowerCase();
        const v = String(item[1]);
        out[k] = out[k] ? `${out[k]}, ${v}` : v;
      }
    }
    return out;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined || v === null) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

async function extractFetchInput(
  input: string | URL | Request,
  init?: RequestInit,
  originalFetch?: typeof globalThis.fetch,
): Promise<{
  method: string;
  url: string;
  headers: Record<string, string>;
  bodyText: string;
  bodyBytes: Uint8Array | null;
  signal: AbortSignal | null;
}> {
  void originalFetch;
  if (typeof Request !== 'undefined' && input instanceof Request) {
    const cloned = input.clone();
    const url = cloned.url;
    const method = (init?.method ?? cloned.method ?? 'GET').toUpperCase();
    const mergedHeaders = {
      ...headersToRecord(cloned.headers),
      ...headersToRecord(init?.headers),
    };
    let bodyBytes: Uint8Array | null = null;
    if (init?.body !== undefined && init.body !== null) {
      bodyBytes = await bodyInitToBytes(init.body);
    } else if (method !== 'GET' && method !== 'HEAD') {
      const ab = await cloned.arrayBuffer();
      if (ab.byteLength > 0) bodyBytes = new Uint8Array(ab);
    }
    const bodyText = bodyBytes ? Buffer.from(bodyBytes).toString('utf8') : '';
    return {
      method,
      url,
      headers: mergedHeaders,
      bodyText,
      bodyBytes,
      signal: init?.signal ?? cloned.signal ?? null,
    };
  }

  const url = typeof input === 'string' ? input : input.toString();
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers = headersToRecord(init?.headers);
  const bodyBytes =
    init?.body !== undefined && init.body !== null ? await bodyInitToBytes(init.body) : null;
  const bodyText = bodyBytes ? Buffer.from(bodyBytes).toString('utf8') : '';
  return {
    method,
    url,
    headers,
    bodyText,
    bodyBytes,
    signal: init?.signal ?? null,
  };
}

async function bodyInitToBytes(body: NonNullable<RequestInit['body']>): Promise<Uint8Array> {
  if (typeof body === 'string') return new TextEncoder().encode(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
    return new TextEncoder().encode(body.toString());
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    return new Uint8Array(await body.arrayBuffer());
  }
  // ReadableStream BodyInit
  const resp = new Response(body);
  return new Uint8Array(await resp.arrayBuffer());
}

export class AgentVcrSession {
  readonly cassettePath: string;
  readonly mode: VcrMode;
  readonly replayPacing: ReplayPacing;
  readonly scrubber: CassetteScrubber;
  readonly options: AgentVcrSessionOptions;
  readonly cassette: AgentVcrCassetteFile;

  private readonly consumedIndices = new Set<number>();
  private readonly pendingStreams = new Set<Promise<void>>();
  private nextHttpSeq = 1;
  private dirty = false;
  private active = false;

  private savedFetch: typeof globalThis.fetch | null = null;
  private savedHttpRequest: typeof http.request | null = null;
  private savedHttpGet: typeof http.get | null = null;
  private savedHttpsRequest: typeof https.request | null = null;
  private savedHttpsGet: typeof https.get | null = null;

  constructor(options: AgentVcrSessionOptions) {
    this.cassettePath = resolveSafeCassettePath(
      options.cassettePath,
      options.cassettesRootDir,
    );
    const envMode = process.env.AGENTVCR_MODE as VcrMode | undefined;
    const defaultMode: VcrMode =
      envMode ?? (process.env.CI === 'true' || process.env.CI === '1' ? 'replay' : 'auto');
    this.mode = options.mode ?? defaultMode;
    this.replayPacing = options.replayPacing ?? 'instant';
    this.scrubber = new CassetteScrubber(options.scrubber);
    this.options = options;

    if (this.mode === 'record' || !existsSync(this.cassettePath)) {
      this.cassette = createEmptyCassette(
        basename(this.cassettePath).replace(/\.agentvcr\.json$|\.json$/i, ''),
      );
      if (this.mode === 'record') {
        this.dirty = true;
      }
    } else {
      this.cassette = loadCassetteFile(this.cassettePath);
    }
    this.nextHttpSeq = this.cassette.httpInteractions.length + 1;
  }

  get stats(): {
    totalRecorded: number;
    replayedCount: number;
    unusedCount: number;
  } {
    const total = this.cassette.httpInteractions.length;
    const replayed = this.consumedIndices.size;
    return {
      totalRecorded: total,
      replayedCount: replayed,
      unusedCount: Math.max(0, total - replayed),
    };
  }

  start(): this {
    if (this.active) return this;
    this.active = true;

    if (this.options.interceptFetch ?? true) {
      this.savedFetch = globalThis.fetch;
      const origFetch = this.savedFetch;
      globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) =>
        this.handleFetch(input, init, origFetch)) as typeof globalThis.fetch;
    }

    if (this.options.interceptNodeHttp ?? true) {
      this.installNodeHttpHooks();
    }

    return this;
  }

  async stop(): Promise<void> {
    const wasActive = this.active;
    this.active = false;
    if (!wasActive && !this.dirty && this.pendingStreams.size === 0) return;

    if (this.savedFetch) {
      globalThis.fetch = this.savedFetch;
      this.savedFetch = null;
    }
    if (this.savedHttpRequest) {
      http.request = this.savedHttpRequest;
      this.savedHttpRequest = null;
    }
    if (this.savedHttpGet) {
      http.get = this.savedHttpGet;
      this.savedHttpGet = null;
    }
    if (this.savedHttpsRequest) {
      https.request = this.savedHttpsRequest;
      this.savedHttpsRequest = null;
    }
    if (this.savedHttpsGet) {
      https.get = this.savedHttpsGet;
      this.savedHttpsGet = null;
    }

    if (this.pendingStreams.size > 0) {
      await Promise.allSettled([...this.pendingStreams]);
    }

    if (this.dirty) {
      saveCassetteFile(this.cassettePath, this.cassette, { touchUpdatedAt: true });
      this.dirty = false;
    }

    if (
      this.options.strictUnusedEntries &&
      (this.mode === 'replay' || (this.mode === 'auto' && !this.dirty))
    ) {
      const unused = this.cassette.httpInteractions.filter(
        (_, idx) => !this.consumedIndices.has(idx),
      );
      if (unused.length > 0) {
        throw new Error(
          `[AgentVCR] strictUnusedEntries violation: ${unused.length} cassette interaction(s) were never replayed (${unused.map((u) => u.id).join(', ')})`,
        );
      }
    }
  }

  private shouldPassthroughHost(urlStr: string): boolean {
    if (this.mode === 'passthrough') return true;
    const list = this.options.passthroughHosts;
    if (!list || list.length === 0) return false;
    try {
      const u = new URL(urlStr);
      return list.some(
        (h) => u.hostname.toLowerCase() === h.toLowerCase() || u.host.toLowerCase() === h.toLowerCase(),
      );
    } catch {
      return false;
    }
  }

  private readonly recomputedHashes = new WeakMap<RecordedHttpInteraction, string>();

  private entryMatchesHash(entry: RecordedHttpInteraction, hash: string): boolean {
    if (entry.fingerprint.hash === hash) return true;
    if (!this.options.canonicalizer) return false;
    let recomputed = this.recomputedHashes.get(entry);
    if (!recomputed) {
      recomputed = computeRequestFingerprint(
        {
          method: entry.request.method,
          url: entry.request.url,
          headers: entry.request.headers,
          bodyText: entry.request.bodyText,
        },
        this.options.canonicalizer,
      ).hash;
      this.recomputedHashes.set(entry, recomputed);
    }
    return recomputed === hash;
  }

  private findMatchingInteraction(hash: string): RecordedHttpInteraction | null {
    // 1. Prefer first unconsumed interaction with matching canonical hash (supports sequential multi-call identical prompts!)
    for (let i = 0; i < this.cassette.httpInteractions.length; i++) {
      const entry = this.cassette.httpInteractions[i]!;
      if (!this.consumedIndices.has(i) && this.entryMatchesHash(entry, hash)) {
        this.consumedIndices.add(i);
        return entry;
      }
    }
    // 2. Fallback to already-consumed identical interaction unless allowSequentialDuplicates === false
    if (this.options.allowSequentialDuplicates ?? true) {
      for (let i = 0; i < this.cassette.httpInteractions.length; i++) {
        const entry = this.cassette.httpInteractions[i]!;
        if (this.entryMatchesHash(entry, hash)) {
          return entry;
        }
      }
    }
    return null;
  }

  /**
   * Core transport-agnostic HTTP handler shared by `globalThis.fetch`, Node `http.request`,
   * and `AgentVcrProxyServer`.
   */
  async executeHttp(
    reqInfo: {
      method: string;
      url: string;
      headers: Record<string, string>;
      bodyText: string;
      bodyBytes: Uint8Array | null;
      signal: AbortSignal | null;
    },
    realFetch: typeof globalThis.fetch,
  ): Promise<Response> {
    if (this.shouldPassthroughHost(reqInfo.url)) {
      return realFetch(reqInfo.url, {
        method: reqInfo.method,
        headers: reqInfo.headers,
        body: reqInfo.bodyBytes ? Buffer.from(reqInfo.bodyBytes) : undefined,
        signal: reqInfo.signal,
      });
    }

    const fp = computeRequestFingerprint(
      {
        method: reqInfo.method,
        url: reqInfo.url,
        headers: reqInfo.headers,
        bodyText: reqInfo.bodyText,
      },
      this.options.canonicalizer,
    );

    const canReplay =
      this.mode === 'replay' ||
      this.mode === 'update-missing' ||
      (this.mode === 'auto' && existsSync(this.cassettePath));

    if (canReplay) {
      const hit = this.findMatchingInteraction(fp.hash);
      if (hit) {
        return this.buildReplayedResponse(hit, reqInfo.signal);
      }
      if (this.mode === 'replay' || (this.mode === 'auto' && existsSync(this.cassettePath))) {
        throw new Error(
          formatDriftErrorMessage(fp, this.cassettePath, this.cassette.httpInteractions),
        );
      }
    }

    // Record live upstream call
    const startedAt = performance.now();
    const liveResp = await realFetch(reqInfo.url, {
      method: reqInfo.method,
      headers: reqInfo.headers,
      body: reqInfo.bodyBytes ? Buffer.from(reqInfo.bodyBytes) : undefined,
      signal: reqInfo.signal,
    });
    const headersLatencyMs = Math.round((performance.now() - startedAt) * 100) / 100;

    const respHeaders: Record<string, string> = {};
    liveResp.headers.forEach((v, k) => {
      const lk = k.toLowerCase();
      // Strip content-encoding / transfer-encoding / content-length because fetch already decoded transport compression
      if (lk !== 'content-encoding' && lk !== 'transfer-encoding' && lk !== 'content-length') {
        respHeaders[lk] = v;
      }
    });

    const contentType = respHeaders['content-type'] ?? '';
    const isStream =
      Boolean(liveResp.body) &&
      (isStreamingContentType(contentType) || fp.isStreamingRequest);

    const scrubbedReq = {
      method: reqInfo.method,
      url: this.scrubber.scrubUrl(reqInfo.url),
      headers: this.scrubber.scrubHeaders(reqInfo.headers),
      bodyText: this.scrubber.scrubText(reqInfo.bodyText),
    };
    const scrubbedRespHeaders = this.scrubber.scrubHeaders(respHeaders);
    const scrubbedFp: typeof fp = {
      ...fp,
      canonicalUrl: this.scrubber.scrubUrl(fp.canonicalUrl),
      canonicalBody: this.scrubber.scrubJsonValue(fp.canonicalBody),
      canonicalBodyText: this.scrubber.scrubText(fp.canonicalBodyText),
    };

    const entryId = `http_${String(this.nextHttpSeq++).padStart(3, '0')}`;

    if (isStream && liveResp.body) {
      let resolveDone!: () => void;
      const donePromise = new Promise<void>((r) => {
        resolveDone = r;
      });
      this.pendingStreams.add(donePromise);

      const streamIsBinary = isBinaryContentType(contentType);
      const teedBody = teeAndCaptureWebStream(
        liveResp.body,
        performance.now(),
        (rawChunks) => {
        try {
          const scrubbedChunks = this.scrubber.scrubStreamChunks(rawChunks);
          const reconstructed = reconstructStreamSummary(
            scrubbedChunks,
            contentType,
            fp.dialect,
            fp.model,
          );
          const entry: RecordedHttpInteraction = {
            id: entryId,
            kind: 'http-stream',
            recordedAt: new Date().toISOString(),
            fingerprint: scrubbedFp,
            request: scrubbedReq,
            response: {
              status: liveResp.status,
              statusText: liveResp.statusText,
              headers: scrubbedRespHeaders,
              latencyMs: headersLatencyMs,
              chunks: scrubbedChunks,
              reconstructed,
            },
          };
          this.cassette.httpInteractions.push(entry);
          this.dirty = true;
        } finally {
          this.pendingStreams.delete(donePromise);
          resolveDone();
        }
      },
        { binary: streamIsBinary },
      );

      return new Response(NULL_BODY_STATUSES.has(liveResp.status) ? null : teedBody, {
        status: liveResp.status,
        statusText: liveResp.statusText,
        headers: respHeaders,
      });
    }

    // Unary response
    const rawBuf = Buffer.from(await liveResp.arrayBuffer());
    const isBinary = isBinaryContentType(contentType);

    const bodyEncoding: 'utf8' | 'base64' = isBinary ? 'base64' : 'utf8';
    const bodyText = isBinary
      ? rawBuf.toString('base64')
      : this.scrubber.scrubText(rawBuf.toString('utf8'));

    const entry: RecordedHttpInteraction = {
      id: entryId,
      kind: 'http-unary',
      recordedAt: new Date().toISOString(),
      fingerprint: scrubbedFp,
      request: scrubbedReq,
      response: {
        status: liveResp.status,
        statusText: liveResp.statusText,
        headers: scrubbedRespHeaders,
        latencyMs: headersLatencyMs,
        bodyEncoding,
        bodyText,
      },
    };
    this.cassette.httpInteractions.push(entry);
    this.dirty = true;

    return new Response(NULL_BODY_STATUSES.has(liveResp.status) ? null : rawBuf, {
      status: liveResp.status,
      statusText: liveResp.statusText,
      headers: respHeaders,
    });
  }

  private async handleFetch(
    input: string | URL | Request,
    init: RequestInit | undefined,
    origFetch: typeof globalThis.fetch,
  ): Promise<Response> {
    const reqInfo = await extractFetchInput(input, init, origFetch);
    return this.executeHttp(reqInfo, origFetch);
  }

  private buildReplayedResponse(
    hit: RecordedHttpInteraction,
    signal?: AbortSignal | null,
  ): Response {
    if (signal?.aborted) {
      throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
    }

    if (NULL_BODY_STATUSES.has(hit.response.status)) {
      return new Response(null, {
        status: hit.response.status,
        statusText: hit.response.statusText,
        headers: hit.response.headers,
      });
    }

    if (hit.kind === 'http-stream' && hit.response.chunks) {
      const stream = createReplayedWebStream(
        hit.response.chunks,
        this.replayPacing,
        signal,
      );
      return new Response(stream, {
        status: hit.response.status,
        statusText: hit.response.statusText,
        headers: hit.response.headers,
      });
    }

    const rawBytes =
      hit.response.bodyEncoding === 'base64'
        ? Buffer.from(hit.response.bodyText ?? '', 'base64')
        : Buffer.from(hit.response.bodyText ?? '', 'utf8');

    return new Response(rawBytes, {
      status: hit.response.status,
      statusText: hit.response.statusText,
      headers: hit.response.headers,
    });
  }

  /**
   * Hooks `http.request`, `http.get`, `https.request`, and `https.get` so libraries
   * built on Node's `ClientRequest` (`axios`, `got`, `superagent`, custom clients)
   * record and replay seamlessly alongside `fetch`!
   */
  private installNodeHttpHooks(): void {
    const realFetch = this.savedFetch ?? globalThis.fetch;
    this.savedHttpRequest = http.request;
    this.savedHttpGet = http.get;
    this.savedHttpsRequest = https.request;
    this.savedHttpsGet = https.get;

    const makeInterceptor = (
      defaultProtocol: 'http:' | 'https:',
      origReqFn: typeof http.request,
    ) => {
      return (
        urlOrOpts: string | URL | RequestOptions,
        optsOrCb?: RequestOptions | ((res: IncomingMessage) => void),
        maybeCb?: (res: IncomingMessage) => void,
      ): ClientRequest => {
        let targetUrl: URL;
        let options: RequestOptions = {};
        let callback: ((res: IncomingMessage) => void) | undefined;

        if (typeof urlOrOpts === 'string' || urlOrOpts instanceof URL) {
          targetUrl = typeof urlOrOpts === 'string' ? new URL(urlOrOpts) : urlOrOpts;
          if (typeof optsOrCb === 'function') {
            callback = optsOrCb;
          } else if (optsOrCb) {
            options = optsOrCb;
            callback = maybeCb;
          }
        } else {
          options = urlOrOpts;
          callback = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
          const proto = options.protocol ?? defaultProtocol;
          const rawHost = String(options.hostname ?? options.host ?? 'localhost');
          const isUnbracketedIpv6 =
            rawHost.includes(':') &&
            !rawHost.startsWith('[') &&
            (options.hostname !== undefined || rawHost.indexOf(':') !== rawHost.lastIndexOf(':'));
          const formattedHost = isUnbracketedIpv6 ? `[${rawHost}]` : rawHost;
          const hasEmbeddedPort =
            !isUnbracketedIpv6 &&
            (formattedHost.startsWith('[') ? /\]:\d+$/.test(formattedHost) : formattedHost.includes(':'));
          const portPart = options.port && !hasEmbeddedPort ? `:${options.port}` : '';
          const pathPart = options.path ?? '/';
          targetUrl = new URL(`${proto}//${formattedHost}${portPart}${pathPart}`);
        }

        if (this.shouldPassthroughHost(targetUrl.toString())) {
          return origReqFn(urlOrOpts as string, optsOrCb as RequestOptions, maybeCb);
        }

        return this.createSyntheticClientRequest(targetUrl, options, realFetch, callback);
      };
    };

    const hookedHttpReq = makeInterceptor('http:', this.savedHttpRequest) as typeof http.request;
    const hookedHttpsReq = makeInterceptor('https:', this.savedHttpsRequest) as typeof https.request;

    http.request = hookedHttpReq;
    http.get = ((...args: Parameters<typeof http.request>) => {
      const req = hookedHttpReq(...args);
      req.end();
      return req;
    }) as typeof http.get;

    https.request = hookedHttpsReq;
    https.get = ((...args: Parameters<typeof https.request>) => {
      const req = hookedHttpsReq(...args);
      req.end();
      return req;
    }) as typeof https.get;
  }

  private createSyntheticClientRequest(
    targetUrl: URL,
    options: RequestOptions,
    realFetch: typeof globalThis.fetch,
    callback?: (res: IncomingMessage) => void,
  ): ClientRequest {
    const self = this;
    const reqEmitter = new EventEmitter() as ClientRequest & {
      _headers: Record<string, string>;
    };
    const reqChunks: Buffer[] = [];
    const abortCtrl = new AbortController();
    const hdrs = headersToRecord(options.headers);
    const method = (options.method ?? 'GET').toUpperCase();
    let ended = false;

    if (callback) {
      reqEmitter.once('response', callback);
    }

    Object.assign(reqEmitter, {
      _headers: hdrs,
      aborted: false,
      destroyed: false,
      setHeader(name: string, value: string | number | readonly string[]) {
        hdrs[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
        return reqEmitter;
      },
      getHeader(name: string) {
        return hdrs[name.toLowerCase()];
      },
      removeHeader(name: string) {
        delete hdrs[name.toLowerCase()];
      },
      flushHeaders() {},
      setNoDelay() {
        return reqEmitter;
      },
      setSocketKeepAlive() {
        return reqEmitter;
      },
      setTimeout(ms: number, cb?: () => void) {
        if (cb) reqEmitter.once('timeout', cb);
        setTimeout(() => {
          if (!ended) reqEmitter.emit('timeout');
        }, ms).unref?.();
        return reqEmitter;
      },
      write(
        chunk: string | Buffer | Uint8Array,
        encodingOrCb?: BufferEncoding | ((error: Error | null | undefined) => void),
        cb?: (error: Error | null | undefined) => void,
      ) {
        const enc = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
        const doneCb = typeof encodingOrCb === 'function' ? encodingOrCb : cb;
        if (chunk) {
          reqChunks.push(
            typeof chunk === 'string' ? Buffer.from(chunk, enc) : Buffer.from(chunk),
          );
        }
        doneCb?.(null);
        return true;
      },
      abort() {
        abortCtrl.abort();
        reqEmitter.emit('abort');
      },
      destroy(err?: Error) {
        abortCtrl.abort(err);
        if (err) reqEmitter.emit('error', err);
        return reqEmitter;
      },
      end(
        chunkOrCb?: string | Buffer | Uint8Array | (() => void),
        encodingOrCb?: BufferEncoding | (() => void),
        cb?: () => void,
      ) {
        if (ended) return reqEmitter;
        ended = true;

        if (chunkOrCb && typeof chunkOrCb !== 'function') {
          const enc = typeof encodingOrCb === 'string' ? encodingOrCb : 'utf8';
          reqChunks.push(
            typeof chunkOrCb === 'string'
              ? Buffer.from(chunkOrCb, enc)
              : Buffer.from(chunkOrCb),
          );
        }
        const finalCb =
          typeof chunkOrCb === 'function'
            ? chunkOrCb
            : typeof encodingOrCb === 'function'
              ? encodingOrCb
              : cb;
        finalCb?.();

        const fullReqBuf = Buffer.concat(reqChunks);
        void (async () => {
          try {
            const resp = await self.executeHttp(
              {
                method,
                url: targetUrl.toString(),
                headers: hdrs,
                bodyText: fullReqBuf.toString('utf8'),
                bodyBytes: fullReqBuf.length > 0 ? new Uint8Array(fullReqBuf) : null,
                signal: abortCtrl.signal,
              },
              realFetch,
            );

            const incoming = new PassThrough() as unknown as IncomingMessage;
            const respHdrs: Record<string, string> = {};
            const rawHeaders: string[] = [];
            resp.headers.forEach((v: string, k: string) => {
              respHdrs[k.toLowerCase()] = v;
              rawHeaders.push(k, v);
            });

            Object.assign(incoming, {
              statusCode: resp.status,
              statusMessage: resp.statusText,
              headers: respHdrs,
              rawHeaders,
              httpVersion: '1.1',
              complete: false,
            });

            reqEmitter.emit('response', incoming);

            if (resp.body) {
              const reader = resp.body.getReader();
              while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                (incoming as unknown as PassThrough).write(Buffer.from(value));
              }
            }
            Object.assign(incoming, { complete: true });
            (incoming as unknown as PassThrough).end();
          } catch (err) {
            reqEmitter.emit('error', err instanceof Error ? err : new Error(String(err)));
          }
        })();

        return reqEmitter;
      },
    });

    return reqEmitter;
  }
}

/**
 * Language-agnostic local HTTP/SSE VCR reverse proxy (`agentvcr proxy`).
 * Lets Python, Go, Rust, Ruby, or `curl` clients record & replay chunked SSE LLM
 * endpoints simply by setting `OPENAI_BASE_URL=http://127.0.0.1:<port>/v1`!
 */
export class AgentVcrProxyServer {
  readonly targetOrigin: string;
  readonly session: AgentVcrSession;
  readonly host: string;
  readonly requestedPort: number;
  private readonly realFetch: typeof globalThis.fetch;
  private server: Server | null = null;
  private boundPort = 0;

  constructor(options: {
    targetOrigin: string;
    cassettePath: string;
    cassettesRootDir?: string;
    mode?: VcrMode;
    replayPacing?: ReplayPacing;
    host?: string;
    port?: number;
    canonicalizer?: AgentVcrSessionOptions['canonicalizer'];
    scrubber?: AgentVcrSessionOptions['scrubber'];
  }) {
    this.targetOrigin = options.targetOrigin.replace(/\/+$/, '');
    this.host = options.host ?? '127.0.0.1';
    this.requestedPort = options.port ?? 0;
    this.realFetch = globalThis.fetch;
    this.session = new AgentVcrSession({
      cassettePath: options.cassettePath,
      ...(options.cassettesRootDir ? { cassettesRootDir: options.cassettesRootDir } : {}),
      mode: options.mode ?? 'auto',
      replayPacing: options.replayPacing ?? 'instant',
      interceptFetch: false,
      interceptNodeHttp: false,
      canonicalizer: {
        urlMatchScope: 'pathname-and-query',
        ...options.canonicalizer,
      },
      ...(options.scrubber ? { scrubber: options.scrubber } : {}),
    });
  }

  get port(): number {
    return this.boundPort;
  }

  get baseUrl(): string {
    return `http://${this.host}:${this.boundPort}`;
  }

  async start(): Promise<{ port: number; baseUrl: string }> {
    if (this.server) return { port: this.boundPort, baseUrl: this.baseUrl };
    this.session.start();
    const srv = createServer((req, res) => {
      void this.handleProxyRequest(req, res);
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
    return { port: this.boundPort, baseUrl: this.baseUrl };
  }

  async stop(): Promise<void> {
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((r) => srv.close(() => r()));
    }
    await this.session.stop();
  }

  private async handleProxyRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const chunks: Buffer[] = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c as Uint8Array));
      }
      const bodyBuf = Buffer.concat(chunks);
      const upstreamUrl = `${this.targetOrigin}${req.url ?? '/'}`;
      const hdrs = headersToRecord(req.headers);
      for (const hop of [
        'host',
        'content-length',
        'connection',
        'keep-alive',
        'proxy-connection',
        'transfer-encoding',
        'te',
        'trailer',
        'upgrade',
      ]) {
        delete hdrs[hop];
      }

      const abortCtrl = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) {
          abortCtrl.abort();
        }
      });

      const vcrResp = await this.session.executeHttp(
        {
          method: (req.method ?? 'GET').toUpperCase(),
          url: upstreamUrl,
          headers: hdrs,
          bodyText: bodyBuf.toString('utf8'),
          bodyBytes: bodyBuf.length > 0 ? new Uint8Array(bodyBuf) : null,
          signal: abortCtrl.signal,
        },
        this.realFetch,
      );

      const outHdrs: Record<string, string> = {};
      vcrResp.headers.forEach((v, k) => {
        outHdrs[k] = v;
      });
      res.writeHead(vcrResp.status, vcrResp.statusText, outHdrs);

      if (vcrResp.body) {
        const reader = vcrResp.body.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          res.write(Buffer.from(value));
        }
      }
      res.end();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'AgentVCRProxyError', message: msg }));
    }
  }
}

export { computeReplayDelayMs };
