import { existsSync, lstatSync, mkdirSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, normalize, relative, resolve, sep } from 'node:path';
import type {
  AgentVcrCassetteFile,
  ScrubberOptions,
  SecretAuditFinding,
  StreamChunkFrame,
} from './types.js';

/**
 * Security Layer for AgentVCR:
 * 1. CVE-2026-19897 Defense-in-Depth Path Containment (`resolveSafeCassettePath` &
 *    `sanitizeRecordingSlug`) — blocks directory traversal (`../`), null bytes,
 *    Windows drive/UNC injections, and file/directory symlink escapes when deriving
 *    cassette paths from test titles or legacy Polly.JS `_pollyjs` / HAR metadata.
 * 2. Cross-Chunk Streaming Secret Scrubber (`CassetteScrubber`) — reassembles
 *    contiguous UTF-8 SSE/NDJSON payloads before scrubbing API keys/tokens so secrets
 *    split across network packet boundaries never leak into `.agentvcr.json` cassettes,
 *    then re-slices cleanly along newline and UTF-16 surrogate-pair-safe boundaries.
 */

const DEFAULT_SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-goog-api-key',
  'anthropic-api-key',
  'openai-api-key',
  'cookie',
  'set-cookie',
  'x-auth-token',
  'x-access-token',
]);

const DEFAULT_SENSITIVE_QUERY_PARAMS = new Set([
  'key',
  'api_key',
  'apikey',
  'token',
  'access_token',
  'auth',
  'signature',
  'sig',
  'x-amz-signature',
  'client_secret',
]);

// Unambiguous credential field names safe to redact on string values inside arbitrary JSON bodies
// (excludes generic words like `key` or `token` so MCP tool JSON Schemas are not clobbered)
const UNAMBIGUOUS_JSON_SECRET_KEYS = new Set([
  ...DEFAULT_SENSITIVE_HEADERS,
  'api_key',
  'apikey',
  'access_token',
  'x-amz-signature',
  'client_secret',
]);

const PEM_KEY_TYPES = ['RSA ', 'EC ', 'OPENSSH ', 'DSA ', 'ENCRYPTED ', ''];

/**
 * Linear O(N) PEM private key detector/replacer immune to quadratic backtracking on
 * inputs with hundreds of unclosed `-----BEGIN PRIVATE KEY-----` markers.
 */
function replaceOrFindPemBlocks(
  text: string,
  onMatch?: (hit: string) => void,
): string {
  let cursor = 0;
  let out = '';
  const beginPrefix = '-----BEGIN ';
  const privateSuffix = 'PRIVATE KEY-----';

  while (cursor < text.length) {
    const bIdx = text.indexOf(beginPrefix, cursor);
    if (bIdx === -1) {
      out += text.slice(cursor);
      break;
    }
    out += text.slice(cursor, bIdx);

    let matchedType: string | null = null;
    for (const kt of PEM_KEY_TYPES) {
      const candidateHeader = `${beginPrefix}${kt}${privateSuffix}`;
      if (text.startsWith(candidateHeader, bIdx)) {
        matchedType = kt;
        break;
      }
    }

    if (matchedType === null) {
      out += beginPrefix;
      cursor = bIdx + beginPrefix.length;
      continue;
    }

    const headerLen = `${beginPrefix}${matchedType}${privateSuffix}`.length;
    const footer = `-----END ${matchedType}${privateSuffix}`;
    const nextBegin = text.indexOf(beginPrefix, bIdx + headerLen);
    const fIdx = text.indexOf(footer, bIdx + headerLen);

    if (fIdx === -1) {
      // No matching END marker anywhere in the rest of the string: emit remaining text in O(1) and stop!
      out += text.slice(bIdx);
      break;
    }

    if (nextBegin !== -1 && nextBegin < fIdx) {
      // Unclosed BEGIN followed by another BEGIN before END: advance past this header without rescanning to EOF
      out += text.slice(bIdx, nextBegin);
      cursor = nextBegin;
      continue;
    }

    const endPos = fIdx + footer.length;
    const hit = text.slice(bIdx, endPos);
    onMatch?.(hit);
    out += '<REDACTED:PEM_PRIVATE_KEY>';
    cursor = endPos;
  }

  return out;
}

const REGEX_SECRET_RULES: ReadonlyArray<{ name: string; placeholder: string; regex: RegExp }> = [
  {
    name: 'ANTHROPIC_API_KEY',
    placeholder: '<REDACTED:ANTHROPIC_KEY>',
    regex: /\bsk-ant-api03-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    name: 'OPENAI_API_KEY',
    placeholder: '<REDACTED:OPENAI_KEY>',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'GOOGLE_API_KEY',
    placeholder: '<REDACTED:GOOGLE_KEY>',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: 'GITHUB_TOKEN',
    placeholder: '<REDACTED:GITHUB_TOKEN>',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b/g,
  },
  {
    name: 'AWS_ACCESS_KEY',
    placeholder: '<REDACTED:AWS_KEY>',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    name: 'STRIPE_KEY',
    placeholder: '<REDACTED:STRIPE_KEY>',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{16,}\b/g,
  },
  {
    name: 'SLACK_TOKEN',
    placeholder: '<REDACTED:SLACK_TOKEN>',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  },
  {
    name: 'BEARER_TOKEN',
    placeholder: 'Bearer <REDACTED:BEARER_TOKEN>',
    regex: /\bBearer\s+(?!<REDACTED)[A-Za-z0-9._~+/=-]{16,}\b/gi,
  },
];

function isOutsideRelative(rel: string): boolean {
  return rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

function pathOrSymlinkExists(p: string): boolean {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Converts an arbitrary test title or Polly.JS recording name into a safe single-segment
 * or multi-segment relative slug guaranteed to contain zero `..`, leading `/`, drive
 * prefixes, or control characters (mitigating CVE-2026-19897).
 */
export function sanitizeRecordingSlug(rawName: string): string {
  if (!rawName || typeof rawName !== 'string') {
    throw new Error('Cassette recording name must be a non-empty string');
  }
  if (rawName.includes('\0')) {
    throw new Error('SecurityError: Null byte detected in cassette recording name');
  }

  const normalizedSlashes = rawName.replace(/\\/g, '/');
  const rawSegments = normalizedSlashes.split('/').filter((s) => s.length > 0);
  if (
    rawSegments.some((seg) => seg === '..' || seg === '.') ||
    /^[A-Za-z]:/.test(normalizedSlashes) ||
    normalizedSlashes.startsWith('//')
  ) {
    throw new Error(
      `SecurityError (CVE-2026-19897 guard): Path traversal or unsafe root rejected in "${rawName}"`,
    );
  }

  const safeSegments = rawSegments
    .map((seg) =>
      seg
        .trim()
        .replace(/[^A-Za-z0-9._-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 120),
    )
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');

  if (safeSegments.length === 0) {
    return 'recording';
  }
  return safeSegments.join('/');
}

/**
 * Resolves a target cassette path and strictly verifies containment inside `rootDir`
 * (when `rootDir` is supplied), preventing file/directory symlink escapes and `../` traversal writes.
 */
export function resolveSafeCassettePath(targetPath: string, rootDir?: string): string {
  if (!targetPath || targetPath.includes('\0')) {
    throw new Error('SecurityError: Invalid cassette file path');
  }

  if (!rootDir) {
    return resolve(targetPath);
  }

  const resolvedRoot = resolve(rootDir);
  mkdirSync(resolvedRoot, { recursive: true });
  const realRoot = realpathSync(resolvedRoot);

  const candidate = isAbsolute(targetPath)
    ? resolve(targetPath)
    : resolve(realRoot, normalize(targetPath));

  const relCandidate = relative(realRoot, candidate);
  if (relCandidate === '' || isOutsideRelative(relCandidate)) {
    throw new Error(
      `SecurityError (CVE-2026-19897 guard): Cassette path "${targetPath}" escapes root "${realRoot}"`,
    );
  }

  // Walk up from `candidate` itself (catching file-level symlinks at `candidate` as well as directory symlinks!)
  let probe = candidate;
  while (!pathOrSymlinkExists(probe) && probe !== dirname(probe)) {
    probe = dirname(probe);
  }
  if (pathOrSymlinkExists(probe)) {
    let realTarget: string;
    try {
      realTarget = realpathSync(probe);
    } catch {
      // Dangling symlink at probe: resolve symlink target parent or reject outright!
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Dangling symlink escape detected under "${targetPath}"`,
      );
    }
    const relReal = relative(realRoot, realTarget);
    if (isOutsideRelative(relReal)) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Symlink escape detected under "${targetPath}"`,
      );
    }
  } else if (existsSync(dirname(candidate))) {
    const realDir = realpathSync(dirname(candidate));
    if (isOutsideRelative(relative(realRoot, realDir))) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Symlink escape detected under "${targetPath}"`,
      );
    }
  }

  return candidate;
}

function snapSafeSplitIndex(str: string, cursor: number, rawEnd: number): number {
  let end = Math.max(cursor + 1, Math.min(str.length, rawEnd));
  if (end >= str.length) return str.length;

  // Prefer a nearby SSE event boundary (`\n\n`) or newline (`\n`) within +/- 32 chars
  const windowStart = Math.max(cursor + 1, end - 32);
  const windowEnd = Math.min(str.length, end + 32);
  const slice = str.slice(windowStart, windowEnd);
  const doubleNl = slice.indexOf('\n\n');
  if (doubleNl !== -1) {
    end = windowStart + doubleNl + 2;
  } else {
    const singleNl = slice.indexOf('\n');
    if (singleNl !== -1) {
      end = windowStart + singleNl + 1;
    }
  }

  // Never split in the middle of a UTF-16 surrogate pair (high 0xD800..0xDBFF, low 0xDC00..0xDFFF)
  if (end < str.length) {
    const prevCode = str.charCodeAt(end - 1);
    const nextCode = str.charCodeAt(end);
    if (prevCode >= 0xd800 && prevCode <= 0xdbff && nextCode >= 0xdc00 && nextCode <= 0xdfff) {
      end++;
    }
  }
  return end;
}

export class CassetteScrubber {
  readonly enabled: boolean;
  private readonly sensitiveHeaders: Set<string>;
  private readonly sensitiveQueryParams: Set<string>;
  private readonly jsonSecretKeys: Set<string>;
  private readonly customPatterns: Array<{ name: string; placeholder: string; regex: RegExp }>;

  constructor(options: ScrubberOptions = {}) {
    this.enabled = options.enabled ?? true;
    const extraHeaders = (options.redactHeaders ?? []).map((h) => h.toLowerCase());
    const extraQuery = (options.redactQueryParams ?? []).map((q) => q.toLowerCase());
    this.sensitiveHeaders = new Set([...DEFAULT_SENSITIVE_HEADERS, ...extraHeaders]);
    this.sensitiveQueryParams = new Set([...DEFAULT_SENSITIVE_QUERY_PARAMS, ...extraQuery]);
    this.jsonSecretKeys = new Set([...UNAMBIGUOUS_JSON_SECRET_KEYS, ...extraHeaders, ...extraQuery]);
    this.customPatterns = (options.customSecretPatterns ?? []).map((p) => ({
      name: p.name,
      placeholder: `<REDACTED:${p.name}>`,
      regex: p.regex,
    }));
  }

  scrubUrl(rawUrl: string): string {
    if (!this.enabled || !rawUrl) return rawUrl;
    try {
      const parsed = new URL(rawUrl);
      let mutated = false;
      for (const key of [...parsed.searchParams.keys()]) {
        if (this.sensitiveQueryParams.has(key.toLowerCase())) {
          parsed.searchParams.set(key, '<REDACTED>');
          mutated = true;
        }
      }
      return this.scrubText(mutated ? parsed.toString() : rawUrl);
    } catch {
      return this.scrubText(rawUrl);
    }
  }

  scrubHeaders(headers: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      const scrubbedVal =
        this.enabled && this.sensitiveHeaders.has(lower)
          ? '<REDACTED>'
          : this.enabled
            ? this.scrubText(v)
            : v;
      Object.defineProperty(out, lower, {
        value: scrubbedVal,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }

  scrubText(text: string): string {
    if (!this.enabled || !text) return text;
    let current = replaceOrFindPemBlocks(text);
    for (const rule of [...REGEX_SECRET_RULES, ...this.customPatterns]) {
      current = current.replace(rule.regex, rule.placeholder);
    }
    return current;
  }

  /**
   * Reassembles contiguous runs of UTF-8 stream chunks, scrubs secrets that may
   * straddle a chunk boundary, and re-slices back into chunk frames along newline and
   * UTF-16 surrogate-pair-safe boundaries while preserving base64 binary frames untouched.
   */
  scrubStreamChunks(chunks: StreamChunkFrame[]): StreamChunkFrame[] {
    if (!this.enabled || chunks.length === 0) return chunks;

    const out: StreamChunkFrame[] = [];
    let idx = 0;
    while (idx < chunks.length) {
      if (chunks[idx]!.encoding === 'base64') {
        out.push(chunks[idx]!);
        idx++;
        continue;
      }

      const runStart = idx;
      while (idx < chunks.length && chunks[idx]!.encoding === 'utf8') {
        idx++;
      }
      const run = chunks.slice(runStart, idx);
      const fullOriginal = run.map((c) => c.data).join('');
      const fullScrubbed = this.scrubText(fullOriginal);

      if (fullScrubbed === fullOriginal) {
        out.push(...run);
        continue;
      }

      const totalOrigLen = Math.max(1, fullOriginal.length);
      const totalNewLen = fullScrubbed.length;
      let cursor = 0;

      for (let i = 0; i < run.length; i++) {
        const frame = run[i]!;
        if (i === run.length - 1 || cursor >= totalNewLen) {
          out.push({
            offsetMs: frame.offsetMs,
            encoding: 'utf8',
            data: fullScrubbed.slice(cursor),
          });
          cursor = totalNewLen;
        } else {
          const targetLen = Math.max(1, Math.round((frame.data.length / totalOrigLen) * totalNewLen));
          const end = snapSafeSplitIndex(fullScrubbed, cursor, cursor + targetLen);
          out.push({
            offsetMs: frame.offsetMs,
            encoding: 'utf8',
            data: fullScrubbed.slice(cursor, end),
          });
          cursor = end;
        }
      }
    }

    return out;
  }

  scrubJsonValue<T>(val: T, seen = new WeakSet<object>()): T {
    if (!this.enabled || val === null || val === undefined) return val;
    if (typeof val === 'string') {
      return this.scrubText(val) as unknown as T;
    }
    if (typeof val !== 'object') {
      return val;
    }
    if (seen.has(val as object)) {
      return '[Circular]' as unknown as T;
    }
    seen.add(val as object);

    if (Array.isArray(val)) {
      return val.map((item) => this.scrubJsonValue(item, seen)) as unknown as T;
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      let nextVal: unknown;
      if (typeof v === 'string' && this.jsonSecretKeys.has(k.toLowerCase())) {
        nextVal = '<REDACTED>';
      } else {
        nextVal = this.scrubJsonValue(v, seen);
      }
      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out as T;
  }
}

/**
 * Scans an existing cassette object across all HTTP, fingerprint, header, stream,
 * reconstructed summary, and MCP notification/request/response surfaces for unredacted credentials.
 */
export function auditCassetteForSecrets(
  cassette: AgentVcrCassetteFile,
  cassettePath: string,
  customSecretPatterns?: Array<{ name: string; regex: RegExp }>,
): SecretAuditFinding[] {
  const findings: SecretAuditFinding[] = [];
  const rules: Array<{ name: string; regex: RegExp }> = [
    ...REGEX_SECRET_RULES.map((r) => ({ name: r.name, regex: r.regex })),
    ...(customSecretPatterns ?? []),
  ];

  const scanString = (text: string | undefined, location: string): void => {
    if (!text) return;
    replaceOrFindPemBlocks(text, (hit) => {
      if (!hit.includes('<REDACTED')) {
        findings.push({
          cassettePath,
          location,
          ruleName: 'PEM_PRIVATE_KEY',
          preview: `${hit.slice(0, 15)}...`,
        });
      }
    });
    for (const rule of rules) {
      const baseFlags = rule.regex.flags.includes('g') ? rule.regex.flags : `${rule.regex.flags}g`;
      const rx = new RegExp(rule.regex.source, baseFlags);
      let m: RegExpExecArray | null;
      while ((m = rx.exec(text)) !== null) {
        const hit = m[0];
        if (!hit) {
          rx.lastIndex++;
          continue;
        }
        if (hit.includes('<REDACTED')) continue;
        findings.push({
          cassettePath,
          location,
          ruleName: rule.name,
          preview: `${hit.slice(0, 7)}...${hit.slice(-3)}`,
        });
      }
    }
  };

  cassette.httpInteractions.forEach((entry, idx) => {
    scanString(entry.request.url, `httpInteractions[${idx}].request.url`);
    scanString(entry.request.bodyText, `httpInteractions[${idx}].request.bodyText`);
    for (const [hk, hv] of Object.entries(entry.request.headers ?? {})) {
      scanString(hv, `httpInteractions[${idx}].request.headers.${hk}`);
    }
    if (entry.fingerprint) {
      scanString(entry.fingerprint.canonicalUrl, `httpInteractions[${idx}].fingerprint.canonicalUrl`);
      scanString(entry.fingerprint.canonicalBodyText, `httpInteractions[${idx}].fingerprint.canonicalBodyText`);
    }
    for (const [hk, hv] of Object.entries(entry.response.headers ?? {})) {
      scanString(hv, `httpInteractions[${idx}].response.headers.${hk}`);
    }
    if (entry.response.bodyText) {
      scanString(entry.response.bodyText, `httpInteractions[${idx}].response.bodyText`);
    }
    if (entry.response.chunks) {
      const joined = entry.response.chunks
        .filter((c) => c.encoding === 'utf8')
        .map((c) => c.data)
        .join('');
      scanString(joined, `httpInteractions[${idx}].response.chunks`);
    }
    if (entry.response.reconstructed) {
      scanString(
        JSON.stringify(entry.response.reconstructed),
        `httpInteractions[${idx}].response.reconstructed`,
      );
    }
  });

  cassette.mcpExchanges.forEach((ex, idx) => {
    scanString(JSON.stringify(ex.request), `mcpExchanges[${idx}].request`);
    if (ex.canonicalParams !== undefined) {
      scanString(JSON.stringify(ex.canonicalParams), `mcpExchanges[${idx}].canonicalParams`);
    }
    if (ex.notifications && ex.notifications.length > 0) {
      scanString(JSON.stringify(ex.notifications), `mcpExchanges[${idx}].notifications`);
    }
    if (ex.response) {
      scanString(JSON.stringify(ex.response), `mcpExchanges[${idx}].response`);
    }
  });

  return findings;
}
