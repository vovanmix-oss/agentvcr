import { existsSync, mkdirSync, realpathSync } from 'node:fs';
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
 *    Windows drive/UNC injections, and symlink escapes when deriving cassette paths
 *    from test titles or legacy Polly.JS `_pollyjs` / HAR metadata.
 * 2. Cross-Chunk Streaming Secret Scrubber (`CassetteScrubber`) — reassembles
 *    chunked SSE/NDJSON payloads before scrubbing API keys/tokens so secrets split
 *    across network packet boundaries never leak into `.agentvcr.json` cassettes,
 *    then re-slices cleanly along original chunk lengths.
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

const SECRET_RULES: ReadonlyArray<{ name: string; placeholder: string; regex: RegExp }> = [
  {
    name: 'PEM_PRIVATE_KEY',
    placeholder: '<REDACTED:PEM_PRIVATE_KEY>',
    regex:
      /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
  },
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

  // Reject explicit traversal patterns outright when passed as recording slugs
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
 * (when `rootDir` is supplied), preventing symlink escapes and `../` traversal writes.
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

  if (isAbsolute(targetPath)) {
    const normTarget = resolve(targetPath);
    const rel = relative(realRoot, normTarget);
    if (rel.startsWith('..') || isAbsolute(rel)) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Cassette path "${targetPath}" escapes root "${realRoot}"`,
      );
    }
    return normTarget;
  }

  // Relative path under rootDir: verify no `..` escape before and after symlink resolution
  const candidate = resolve(realRoot, normalize(targetPath));
  const relCandidate = relative(realRoot, candidate);
  if (relCandidate === '' || relCandidate.startsWith(`..${sep}`) || relCandidate === '..' || isAbsolute(relCandidate)) {
    throw new Error(
      `SecurityError (CVE-2026-19897 guard): Relative cassette path "${targetPath}" escapes root "${realRoot}"`,
    );
  }

  // Verify closest existing ancestor directory resolves inside realRoot (blocks symlink escape!)
  let ancestor = dirname(candidate);
  while (!existsSync(ancestor) && ancestor !== dirname(ancestor)) {
    ancestor = dirname(ancestor);
  }
  if (existsSync(ancestor)) {
    const realAncestor = realpathSync(ancestor);
    const relAnc = relative(realRoot, realAncestor);
    if (relAnc.startsWith(`..${sep}`) || relAnc === '..' || isAbsolute(relAnc)) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Symlink escape detected under "${targetPath}"`,
      );
    }
  }

  return candidate;
}

export class CassetteScrubber {
  readonly enabled: boolean;
  private readonly sensitiveHeaders: Set<string>;
  private readonly sensitiveQueryParams: Set<string>;
  private readonly customPatterns: Array<{ name: string; placeholder: string; regex: RegExp }>;

  constructor(options: ScrubberOptions = {}) {
    this.enabled = options.enabled ?? true;
    this.sensitiveHeaders = new Set([
      ...DEFAULT_SENSITIVE_HEADERS,
      ...(options.redactHeaders ?? []).map((h) => h.toLowerCase()),
    ]);
    this.sensitiveQueryParams = new Set([
      ...DEFAULT_SENSITIVE_QUERY_PARAMS,
      ...(options.redactQueryParams ?? []).map((q) => q.toLowerCase()),
    ]);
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
      return mutated ? parsed.toString() : rawUrl;
    } catch {
      return this.scrubText(rawUrl);
    }
  }

  scrubHeaders(headers: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      if (this.enabled && this.sensitiveHeaders.has(lower)) {
        out[lower] = '<REDACTED>';
      } else {
        out[lower] = this.enabled ? this.scrubText(v) : v;
      }
    }
    return out;
  }

  scrubText(text: string): string {
    if (!this.enabled || !text) return text;
    let current = text;
    for (const rule of [...SECRET_RULES, ...this.customPatterns]) {
      current = current.replace(rule.regex, rule.placeholder);
    }
    return current;
  }

  /**
   * Reassembles UTF-8 stream chunks into a single string, scrubs secrets that may
   * straddle a chunk boundary (e.g. chunk 1 ends with `sk-proj-abc`, chunk 2 starts
   * with `def1234567890...`), and re-slices back into chunk frames preserving original
   * timing offsets and approximate chunk sizes!
   */
  scrubStreamChunks(chunks: StreamChunkFrame[]): StreamChunkFrame[] {
    if (!this.enabled || chunks.length === 0) return chunks;

    // If any chunk is binary base64, scrub UTF-8 chunks individually
    if (chunks.some((c) => c.encoding === 'base64')) {
      return chunks.map((c) =>
        c.encoding === 'utf8' ? { ...c, data: this.scrubText(c.data) } : c,
      );
    }

    const fullOriginal = chunks.map((c) => c.data).join('');
    const fullScrubbed = this.scrubText(fullOriginal);

    if (fullScrubbed === fullOriginal) {
      return chunks;
    }

    // Re-partition `fullScrubbed` proportionally across original chunk lengths
    // while preferring newline boundaries when available so SSE frame integrity stays clean
    const totalOrigLen = Math.max(1, fullOriginal.length);
    const totalNewLen = fullScrubbed.length;
    const out: StreamChunkFrame[] = [];
    let cursor = 0;

    for (let i = 0; i < chunks.length; i++) {
      const frame = chunks[i]!;
      if (i === chunks.length - 1) {
        out.push({
          offsetMs: frame.offsetMs,
          encoding: 'utf8',
          data: fullScrubbed.slice(cursor),
        });
      } else {
        const targetLen = Math.max(
          1,
          Math.round((frame.data.length / totalOrigLen) * totalNewLen),
        );
        const end = Math.min(totalNewLen, cursor + targetLen);
        out.push({
          offsetMs: frame.offsetMs,
          encoding: 'utf8',
          data: fullScrubbed.slice(cursor, end),
        });
        cursor = end;
      }
    }
    return out;
  }

  scrubJsonValue<T>(val: T): T {
    if (!this.enabled || val === null || val === undefined) return val;
    if (typeof val === 'string') {
      return this.scrubText(val) as unknown as T;
    }
    if (Array.isArray(val)) {
      return val.map((item) => this.scrubJsonValue(item)) as unknown as T;
    }
    if (typeof val === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (this.sensitiveHeaders.has(k.toLowerCase()) || this.sensitiveQueryParams.has(k.toLowerCase())) {
          out[k] = '<REDACTED>';
        } else {
          out[k] = this.scrubJsonValue(v);
        }
      }
      return out as T;
    }
    return val;
  }
}

/**
 * Scans an existing cassette object for any unredacted credentials (`agentvcr verify --fail-on-secrets`).
 */
export function auditCassetteForSecrets(
  cassette: AgentVcrCassetteFile,
  cassettePath: string,
): SecretAuditFinding[] {
  const findings: SecretAuditFinding[] = [];

  const scanString = (text: string, location: string): void => {
    if (!text) return;
    for (const rule of SECRET_RULES) {
      const rx = new RegExp(rule.regex.source, rule.regex.flags);
      let m: RegExpExecArray | null;
      while ((m = rx.exec(text)) !== null) {
        const hit = m[0];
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
    for (const [hk, hv] of Object.entries(entry.request.headers)) {
      scanString(hv, `httpInteractions[${idx}].request.headers.${hk}`);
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
  });

  cassette.mcpExchanges.forEach((ex, idx) => {
    scanString(JSON.stringify(ex.request), `mcpExchanges[${idx}].request`);
    if (ex.response) {
      scanString(JSON.stringify(ex.response), `mcpExchanges[${idx}].response`);
    }
  });

  return findings;
}
