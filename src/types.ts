/**
 * Core domain types for AgentVCR v1 cassettes: unary HTTP, chunked SSE/NDJSON
 * streams, MCP 2025-11-25 stdio & Streamable HTTP JSON-RPC transcripts, semantic
 * request matching, and drift diagnostics.
 */

export type VcrMode = 'auto' | 'record' | 'replay' | 'update-missing' | 'passthrough';

export type ReplayPacing = 'instant' | 'realtime' | { speedup: number };

export type LlmProviderDialect =
  | 'openai-chat'
  | 'openai-responses'
  | 'openai-embeddings'
  | 'anthropic-messages'
  | 'gemini-generate'
  | 'mcp-jsonrpc'
  | 'generic-http';

export interface CanonicalRequestFingerprint {
  hash: string;
  dialect: LlmProviderDialect;
  method: string;
  canonicalUrl: string;
  model: string | null;
  isStreamingRequest: boolean;
  canonicalHeaders: Record<string, string>;
  canonicalBody: unknown;
  canonicalBodyText: string;
}

export interface StreamChunkFrame {
  /** Milliseconds elapsed since response headers arrived (or previous chunk) */
  offsetMs: number;
  encoding: 'utf8' | 'base64';
  data: string;
}

export interface ReconstructedStreamSummary {
  protocol: 'sse' | 'ndjson' | 'raw-chunks';
  provider: string | null;
  model: string | null;
  eventCount: number;
  ttftMs: number;
  totalStreamMs: number;
  assembledText: string;
  reasoningText?: string;
  toolCalls: Array<{
    id?: string;
    name: string;
    argumentsJson: string;
  }>;
  usage?: {
    inputTokens?: number;
    outputTokens?: number;
    cachedInputTokens?: number;
    reasoningTokens?: number;
  };
}

export interface RecordedHttpInteraction {
  id: string;
  kind: 'http-unary' | 'http-stream';
  recordedAt: string;
  fingerprint: CanonicalRequestFingerprint;
  request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    bodyText: string;
  };
  response: {
    status: number;
    statusText: string;
    headers: Record<string, string>;
    latencyMs: number;
    /** Populated for `http-unary` */
    bodyText?: string;
    bodyEncoding?: 'utf8' | 'base64';
    /** Populated for `http-stream` */
    chunks?: StreamChunkFrame[];
    reconstructed?: ReconstructedStreamSummary;
  };
}

export interface McpJsonRpcMessage {
  jsonrpc: '2.0';
  id?: string | number | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface RecordedMcpExchange {
  id: string;
  recordedAt: string;
  transport: 'stdio' | 'streamable-http';
  method: string;
  canonicalParamsHash: string;
  canonicalParams: unknown;
  request: McpJsonRpcMessage;
  /** Zero or more server notifications emitted prior to final response */
  notifications: Array<{
    offsetMs: number;
    message: McpJsonRpcMessage;
  }>;
  /** Present for JSON-RPC requests (`id !== undefined`), null for client notifications */
  response: McpJsonRpcMessage | null;
  durationMs: number;
}

export interface AgentVcrCassetteFile {
  schemaVersion: 'agentvcr/v1';
  name: string;
  createdAt: string;
  updatedAt: string;
  metadata?: {
    migratedFrom?: string;
    sourceRepo?: string;
    tags?: string[];
  };
  httpInteractions: RecordedHttpInteraction[];
  mcpExchanges: RecordedMcpExchange[];
}

export interface CanonicalizerOptions {
  /** Match on HTTP method (default: true) */
  matchMethod?: boolean;
  /** Match on scheme + host + pathname + normalized query (default: true; set 'pathname-only' for proxy replay against different ports) */
  urlMatchScope?: 'full' | 'pathname-and-query' | 'pathname-only';
  /** Extra headers that MUST match (default: [] — volatile headers are ignored by default) */
  matchHeaders?: string[];
  /** Query parameters to strip from URL matching & redact (e.g. api_key, key, token, sig) */
  ignoreQueryParams?: string[];
  /** Dot-separated JSON paths to strip before hashing request bodies (e.g. ["metadata.trace_id", "user"]) */
  ignoreJsonPaths?: string[];
  /** Regex patterns replaced inside prompt strings before hashing (e.g. dynamic ISO timestamps) */
  volatileTextPatterns?: Array<{ pattern: RegExp; replacement?: string }>;
  /** Alpha-rename ephemeral LLM tool_call IDs (`call_*`, `toolu_*`) across multi-turn histories (default: true) */
  normalizeToolCallIds?: boolean;
}

export interface ScrubberOptions {
  enabled?: boolean;
  redactHeaders?: string[];
  redactQueryParams?: string[];
  customSecretPatterns?: Array<{ name: string; regex: RegExp }>;
}

export interface AgentVcrSessionOptions {
  cassettePath: string;
  cassettesRootDir?: string;
  mode?: VcrMode;
  replayPacing?: ReplayPacing;
  interceptFetch?: boolean;
  interceptNodeHttp?: boolean;
  allowSequentialDuplicates?: boolean;
  strictUnusedEntries?: boolean;
  canonicalizer?: CanonicalizerOptions;
  scrubber?: ScrubberOptions;
  passthroughHosts?: string[];
}

export interface DriftCandidateDiagnostic {
  entryId: string;
  similarityScore: number;
  method: string;
  url: string;
  model: string | null;
  differences: string[];
}

export interface SecretAuditFinding {
  cassettePath: string;
  location: string;
  ruleName: string;
  preview: string;
}

export interface CassetteVerifyReport {
  scannedFiles: number;
  totalHttpInteractions: number;
  totalMcpExchanges: number;
  secretFindings: SecretAuditFinding[];
  schemaErrors: Array<{ cassettePath: string; error: string }>;
  staleFiles: Array<{ cassettePath: string; ageDays: number }>;
  passed: boolean;
}
