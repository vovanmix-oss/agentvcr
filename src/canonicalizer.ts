import { createHash } from 'node:crypto';
import type {
  CanonicalRequestFingerprint,
  CanonicalizerOptions,
  DriftCandidateDiagnostic,
  LlmProviderDialect,
  RecordedHttpInteraction,
} from './types.js';

/**
 * Provider-aware Semantic Request Canonicalizer & Pinpoint Drift Diff Engine.
 * Byte-for-byte compatible with the AgentVCR Python SDK (`python/agentvcr/cassette.py`).
 */

const DEFAULT_IGNORED_QUERY_PARAMS = new Set([
  'key',
  'api_key',
  'apikey',
  'token',
  'access_token',
  'sig',
  'signature',
  '_t',
  'timestamp',
]);

const DEFAULT_IGNORED_JSON_PATHS = new Set([
  'metadata.trace_id',
  'metadata.run_id',
  'metadata.request_id',
  'safety_identifier',
  'safetyIdentifier',
  'prompt_cache_key',
]);

function defineSafeProp(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function compareCodePointOrder(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function detectLlmDialect(urlStr: string, parsedBody: unknown): LlmProviderDialect {
  let pathname = urlStr;
  try {
    pathname = new URL(urlStr, 'http://agentvcr.local').pathname;
  } catch {
    // keep raw path
  }
  const lower = pathname.toLowerCase();

  if (lower.endsWith('/chat/completions')) return 'openai-chat';
  if (lower.endsWith('/responses')) return 'openai-responses';
  if (lower.endsWith('/embeddings')) return 'openai-embeddings';
  if (lower.endsWith('/v1/messages') || lower.endsWith('/messages')) {
    if (parsedBody && typeof parsedBody === 'object' && 'max_tokens' in parsedBody) {
      return 'anthropic-messages';
    }
  }
  if (lower.includes(':generatecontent') || lower.includes(':streamgeneratecontent')) {
    return 'gemini-generate';
  }
  if (
    parsedBody &&
    typeof parsedBody === 'object' &&
    (parsedBody as Record<string, unknown>).jsonrpc === '2.0'
  ) {
    return 'mcp-jsonrpc';
  }
  return 'generic-http';
}

export function canonicalizeUrl(rawUrl: string, options: CanonicalizerOptions = {}): string {
  const scope = options.urlMatchScope ?? 'full';
  const ignored = new Set([
    ...DEFAULT_IGNORED_QUERY_PARAMS,
    ...(options.ignoreQueryParams ?? []).map((p) => p.toLowerCase()),
  ]);

  const trimmed = rawUrl.trim();
  const isRelative = trimmed.startsWith('/');

  try {
    const u = isRelative ? new URL(trimmed, 'http://agentvcr.local') : new URL(trimmed);
    if (scope === 'pathname-only') {
      return u.pathname;
    }
    const pairs: Array<[string, string]> = [];
    for (const [k, v] of u.searchParams.entries()) {
      if (!ignored.has(k.toLowerCase())) {
        pairs.push([k, v]);
      }
    }
    // Sort strictly by raw Unicode code-unit order (matches Python tuple sort byte-for-byte!)
    pairs.sort((a, b) =>
      a[0] === b[0] ? compareCodePointOrder(a[1], b[1]) : compareCodePointOrder(a[0], b[0]),
    );
    const qs =
      pairs.length > 0
        ? '?' + pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
        : '';

    if (scope === 'pathname-and-query' || isRelative) {
      return `${u.pathname}${qs}`;
    }
    return `${u.protocol}//${u.host.toLowerCase()}${u.pathname}${qs}`;
  } catch {
    if (scope === 'pathname-only') {
      const qIdx = trimmed.indexOf('?');
      return qIdx >= 0 ? trimmed.slice(0, qIdx) : trimmed;
    }
    return trimmed;
  }
}

function applyVolatileTextPatterns(
  text: string,
  patterns?: Array<{ pattern: RegExp; replacement?: string }>,
): string {
  if (!patterns || patterns.length === 0) return text;
  let out = text;
  for (const item of patterns) {
    out = out.replace(item.pattern, item.replacement ?? '<VOLATILE>');
  }
  return out;
}

/**
 * Alpha-renames ephemeral LLM tool call IDs (`call_*`, `toolu_*`, `fc_*`) consistently
 * in first-seen order across an entire multi-turn request payload.
 */
function alphaRenameToolCallIds(root: unknown): unknown {
  const idMap = new Map<string, string>();
  const mapId = (rawId: string): string => {
    const existing = idMap.get(rawId);
    if (existing) return existing;
    const next = `$TOOL_CALL_${idMap.size}`;
    idMap.set(rawId, next);
    return next;
  };

  const transform = (node: unknown): unknown => {
    if (node === null || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map(transform);

    const rec = node as Record<string, unknown>;
    const out: Record<string, unknown> = {};

    for (const [k, v] of Object.entries(rec)) {
      if (
        (k === 'tool_call_id' || k === 'tool_use_id' || k === 'call_id') &&
        typeof v === 'string' &&
        v.length > 0
      ) {
        defineSafeProp(out, k, mapId(v));
      } else if (
        k === 'id' &&
        typeof v === 'string' &&
        (rec.type === 'tool_use' ||
          rec.type === 'function' ||
          rec.type === 'function_call' ||
          v.startsWith('call_') ||
          v.startsWith('toolu_'))
      ) {
        defineSafeProp(out, k, mapId(v));
      } else {
        defineSafeProp(out, k, transform(v));
      }
    }
    return out;
  };

  return transform(root);
}

function isIgnoredJsonPath(fullPath: string, key: string, ignoredPaths: Set<string>): boolean {
  if (ignoredPaths.has(fullPath)) return true;
  if (ignoredPaths.has(`*.${key}`)) return true;
  return false;
}

function stripAndSortJson(
  node: unknown,
  pathPrefix: string,
  ignoredPaths: Set<string>,
  volatilePatterns?: Array<{ pattern: RegExp; replacement?: string }>,
): unknown {
  if (typeof node === 'string') {
    return applyVolatileTextPatterns(node, volatilePatterns);
  }
  if (typeof node === 'number') {
    return Object.is(node, -0) ? 0 : node;
  }
  if (node === null || typeof node !== 'object') {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item) => stripAndSortJson(item, pathPrefix, ignoredPaths, volatilePatterns));
  }

  const rec = node as Record<string, unknown>;
  const sortedKeys = Object.keys(rec).sort(compareCodePointOrder);
  const out: Record<string, unknown> = {};

  for (const key of sortedKeys) {
    const fullPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    if (isIgnoredJsonPath(fullPath, key, ignoredPaths)) {
      continue;
    }
    // Strip JSON-RPC volatile top-level `id` when matching MCP requests semantically
    if (!pathPrefix && key === 'id' && rec.jsonrpc === '2.0') {
      continue;
    }
    const val = rec[key];
    if (val === undefined) continue;
    defineSafeProp(out, key, stripAndSortJson(val, fullPath, ignoredPaths, volatilePatterns));
  }
  return out;
}

export function extractModelAndStreamFlag(
  dialect: LlmProviderDialect,
  urlStr: string,
  parsedBody: unknown,
): { model: string | null; isStreamingRequest: boolean } {
  let model: string | null = null;
  let isStreamingRequest = false;

  if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
    const rec = parsedBody as Record<string, unknown>;
    if (typeof rec.model === 'string') model = rec.model;
    if (rec.stream === true) isStreamingRequest = true;
  }

  if (dialect === 'gemini-generate') {
    const m = /\/models\/([^/:?]+):(stream)?generateContent/i.exec(urlStr);
    if (m?.[1] && !model) model = m[1];
    if (m?.[2]) isStreamingRequest = true;
    if (urlStr.toLowerCase().includes('alt=sse')) isStreamingRequest = true;
  }

  return { model, isStreamingRequest };
}

export function computeRequestFingerprint(
  input: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    bodyText?: string;
  },
  options: CanonicalizerOptions = {},
): CanonicalRequestFingerprint {
  const method = (options.matchMethod ?? true) ? input.method.toUpperCase() : 'ANY';
  const canonicalUrl = canonicalizeUrl(input.url, options);

  const canonicalHeaders: Record<string, string> = {};
  if (options.matchHeaders && options.matchHeaders.length > 0 && input.headers) {
    const lowerMap: Record<string, string> = Object.create(null) as Record<string, string>;
    for (const [hk, hv] of Object.entries(input.headers)) {
      lowerMap[hk.toLowerCase()] = hv.trim();
    }
    for (const wanted of [...options.matchHeaders].map((h) => h.toLowerCase()).sort(compareCodePointOrder)) {
      if (lowerMap[wanted] !== undefined) {
        defineSafeProp(canonicalHeaders, wanted, lowerMap[wanted]!);
      }
    }
  }

  const rawBody = input.bodyText ?? '';
  let parsedBody: unknown = undefined;
  let isJson = false;
  if (rawBody.trim().length > 0) {
    try {
      parsedBody = JSON.parse(rawBody);
      isJson = true;
    } catch {
      parsedBody = applyVolatileTextPatterns(rawBody, options.volatileTextPatterns);
    }
  }

  const dialect = detectLlmDialect(input.url, isJson ? parsedBody : undefined);
  const { model, isStreamingRequest } = extractModelAndStreamFlag(
    dialect,
    input.url,
    isJson ? parsedBody : undefined,
  );

  const ignoredPaths = new Set([...DEFAULT_IGNORED_JSON_PATHS, ...(options.ignoreJsonPaths ?? [])]);

  let canonicalBody: unknown = '';
  let canonicalBodyText = '';

  if (isJson) {
    const idNormalized =
      options.normalizeToolCallIds ?? true ? alphaRenameToolCallIds(parsedBody) : parsedBody;
    canonicalBody = stripAndSortJson(idNormalized, '', ignoredPaths, options.volatileTextPatterns);
    canonicalBodyText = JSON.stringify(canonicalBody);
  } else if (typeof parsedBody === 'string') {
    canonicalBody = parsedBody;
    canonicalBodyText = parsedBody;
  }

  const hashPayload = JSON.stringify({
    method,
    url: canonicalUrl,
    headers: canonicalHeaders,
    body: canonicalBody,
  });

  const hash = createHash('sha256').update(hashPayload).digest('hex');

  return {
    hash,
    dialect,
    method,
    canonicalUrl,
    model,
    isStreamingRequest,
    canonicalHeaders,
    canonicalBody,
    canonicalBodyText,
  };
}

function collectJsonDiffs(
  expected: unknown,
  actual: unknown,
  pathStr: string,
  diffs: string[],
  maxDiffs = 8,
): void {
  if (diffs.length >= maxDiffs) return;
  if (Object.is(expected, actual)) return;

  if (
    expected === null ||
    actual === null ||
    typeof expected !== 'object' ||
    typeof actual !== 'object' ||
    Array.isArray(expected) !== Array.isArray(actual)
  ) {
    const expPreview = JSON.stringify(expected)?.slice(0, 80) ?? 'undefined';
    const actPreview = JSON.stringify(actual)?.slice(0, 80) ?? 'undefined';
    diffs.push(`${pathStr || 'body'}: recorded ${expPreview} != actual ${actPreview}`);
    return;
  }

  if (Array.isArray(expected) && Array.isArray(actual)) {
    if (expected.length !== actual.length) {
      diffs.push(`${pathStr || 'body'}.length: recorded ${expected.length} != actual ${actual.length}`);
    }
    const len = Math.min(expected.length, actual.length);
    for (let i = 0; i < len; i++) {
      collectJsonDiffs(expected[i], actual[i], `${pathStr}[${i}]`, diffs, maxDiffs);
      if (diffs.length >= maxDiffs) return;
    }
    return;
  }

  const expObj = expected as Record<string, unknown>;
  const actObj = actual as Record<string, unknown>;
  const allKeys = [...new Set([...Object.keys(expObj), ...Object.keys(actObj)])].sort(compareCodePointOrder);

  for (const k of allKeys) {
    const subPath = pathStr ? `${pathStr}.${k}` : k;
    if (!Object.hasOwn(expObj, k)) {
      diffs.push(`${subPath}: added in live request (${JSON.stringify(actObj[k])?.slice(0, 60)})`);
    } else if (!Object.hasOwn(actObj, k)) {
      diffs.push(`${subPath}: missing in live request (recorded ${JSON.stringify(expObj[k])?.slice(0, 60)})`);
    } else {
      collectJsonDiffs(expObj[k], actObj[k], subPath, diffs, maxDiffs);
    }
    if (diffs.length >= maxDiffs) return;
  }
}

function tokenJaccardSimilarity(a: string, b: string): number {
  if (a === b) return 1;
  if (!a || !b) return 0;
  const setA = new Set(a.split(/[^A-Za-z0-9_]+/).filter(Boolean));
  const setB = new Set(b.split(/[^A-Za-z0-9_]+/).filter(Boolean));
  if (setA.size === 0 && setB.size === 0) return 1;
  let inter = 0;
  for (const tok of setA) {
    if (setB.has(tok)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union > 0 ? inter / union : 0;
}

/**
 * Finds the closest recorded HTTP interaction in a cassette when strict replay misses
 * and produces human-readable structural diffs so CI failures take seconds to diagnose.
 */
export function explainClosestMatchDrift(
  liveFp: CanonicalRequestFingerprint,
  candidates: RecordedHttpInteraction[],
): DriftCandidateDiagnostic | null {
  if (candidates.length === 0) return null;

  let best: RecordedHttpInteraction | null = null;
  let bestScore = -1;

  for (const entry of candidates) {
    let score = 0;
    if (entry.fingerprint.method === liveFp.method) score += 0.2;
    if (entry.fingerprint.canonicalUrl === liveFp.canonicalUrl) {
      score += 0.35;
    } else if (
      canonicalizeUrl(entry.request.url, { urlMatchScope: 'pathname-only' }) ===
      canonicalizeUrl(liveFp.canonicalUrl, { urlMatchScope: 'pathname-only' })
    ) {
      score += 0.25;
    }
    if (entry.fingerprint.model && entry.fingerprint.model === liveFp.model) {
      score += 0.15;
    }
    score += 0.3 * tokenJaccardSimilarity(entry.fingerprint.canonicalBodyText, liveFp.canonicalBodyText);

    if (score > bestScore) {
      bestScore = score;
      best = entry;
    }
  }

  if (!best) return null;

  const differences: string[] = [];
  if (best.fingerprint.method !== liveFp.method) {
    differences.push(`HTTP method: recorded ${best.fingerprint.method} != actual ${liveFp.method}`);
  }
  if (best.fingerprint.canonicalUrl !== liveFp.canonicalUrl) {
    differences.push(
      `Canonical URL: recorded "${best.fingerprint.canonicalUrl}" != actual "${liveFp.canonicalUrl}"`,
    );
  }
  collectJsonDiffs(best.fingerprint.canonicalBody, liveFp.canonicalBody, 'body', differences, 8);

  return {
    entryId: best.id,
    similarityScore: Math.round(bestScore * 100) / 100,
    method: best.request.method,
    url: best.request.url,
    model: best.fingerprint.model,
    differences,
  };
}

export function formatDriftErrorMessage(
  liveFp: CanonicalRequestFingerprint,
  cassettePath: string,
  candidates: RecordedHttpInteraction[],
): string {
  const lines = [
    `[AgentVCR] Strict replay cache miss for ${liveFp.method} ${liveFp.canonicalUrl}${liveFp.model ? ` (model=${liveFp.model})` : ''}`,
    `  Cassette: ${cassettePath} (${candidates.length} recorded interaction(s))`,
    `  Fingerprint: ${liveFp.hash.slice(0, 16)}`,
  ];

  const diag = explainClosestMatchDrift(liveFp, candidates);
  if (diag) {
    lines.push(
      `  Closest recorded entry: ${diag.entryId} (${Math.round(diag.similarityScore * 100)}% similarity, ${diag.method} ${diag.url})`,
    );
    for (const diff of diag.differences) {
      lines.push(`    - ${diff}`);
    }
  } else {
    lines.push('  Cassette contains 0 recorded HTTP interactions. Re-run with AGENTVCR_MODE=record locally.');
  }

  return lines.join('\n');
}
