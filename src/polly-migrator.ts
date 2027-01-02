import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join, relative } from 'node:path';
import { computeRequestFingerprint } from './canonicalizer.js';
import { createEmptyCassette, saveCassetteFile } from './http-interceptor.js';
import {
  CassetteScrubber,
  resolveSafeCassettePath,
  sanitizeRecordingSlug,
} from './security.js';
import {
  isStreamingContentType,
  reconstructStreamSummary,
} from './sse-stream.js';
import type {
  AgentVcrCassetteFile,
  CanonicalizerOptions,
  RecordedHttpInteraction,
  ScrubberOptions,
  StreamChunkFrame,
} from './types.js';

/**
 * 1-Command Polly.JS (`recording.har`) -> AgentVCR (`.agentvcr.json`) Migrator:
 *
 * - Eliminates `CVE-2026-19897` arbitrary file-write exposure by sanitizing `_recordingName`
 *   and HAR folder hierarchies through `sanitizeRecordingSlug` + `resolveSafeCassettePath`.
 * - Scrubs plaintext API keys, `Authorization` headers, cookies, and URL query tokens that
 *   legacy Polly.JS recordings frequently committed unredacted.
 * - Splits concatenated `text/event-stream` HAR bodies back into discrete SSE frames and
 *   reconstructs OpenAI / Anthropic / Gemini message & tool-call summaries.
 */

interface HarHeader {
  name: string;
  value: string;
}

interface HarEntry {
  startedDateTime?: string;
  time?: number;
  request: {
    method: string;
    url: string;
    headers?: HarHeader[];
    postData?: {
      mimeType?: string;
      text?: string;
    };
  };
  response: {
    status: number;
    statusText?: string;
    headers?: HarHeader[];
    content?: {
      mimeType?: string;
      text?: string;
      encoding?: string;
    };
  };
}

interface HarArchive {
  log?: {
    _recordingName?: string;
    creator?: { name?: string; version?: string };
    entries?: HarEntry[];
  };
}

export interface PollyMigrationItemResult {
  sourceHarPath: string;
  outputCassettePath: string;
  interactionsMigrated: number;
  streamsReconstructed: number;
}

export interface PollyDirectoryMigrationReport {
  migratedCount: number;
  rejectedUnsafePaths: Array<{ sourceHarPath: string; reason: string }>;
  items: PollyMigrationItemResult[];
}

function harHeadersToRecord(list?: HarHeader[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of list ?? []) {
    if (!h || typeof h.name !== 'string') continue;
    const key = h.name.toLowerCase();
    const val = String(h.value ?? '');
    out[key] = out[key] ? `${out[key]}, ${val}` : val;
  }
  return out;
}

function splitHarSseTextIntoFrames(rawText: string, totalMs: number): StreamChunkFrame[] {
  const normalized = rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const parts = normalized.split('\n\n').filter((p) => p.length > 0);
  if (parts.length <= 1) {
    return [{ offsetMs: Math.max(0, totalMs), encoding: 'utf8', data: rawText }];
  }
  const perFrameMs = Math.round((Math.max(0, totalMs) / parts.length) * 100) / 100;
  return parts.map((p) => ({
    offsetMs: perFrameMs,
    encoding: 'utf8' as const,
    data: `${p}\n\n`,
  }));
}

export function convertPollyHarObject(
  har: HarArchive,
  fallbackName: string,
  options?: {
    canonicalizer?: CanonicalizerOptions;
    scrubber?: ScrubberOptions;
  },
): { cassette: AgentVcrCassetteFile; safeSlug: string; streamsReconstructed: number } {
  const rawRecName = har.log?._recordingName?.trim() || fallbackName;
  // Throws SecurityError if rawRecName contains `../`, null byte, or drive escape!
  const safeSlug = sanitizeRecordingSlug(rawRecName);

  const scrubber = new CassetteScrubber(options?.scrubber);
  const cassette = createEmptyCassette(safeSlug);
  cassette.metadata = {
    migratedFrom: `pollyjs-har (${har.log?.creator?.name ?? 'HAR'})`,
  };

  let streamsReconstructed = 0;
  const entries = har.log?.entries ?? [];

  entries.forEach((entry, idx) => {
    const method = (entry.request?.method ?? 'GET').toUpperCase();
    const rawUrl = entry.request?.url ?? 'http://localhost/';
    const reqHeaders = harHeadersToRecord(entry.request?.headers);
    const reqBody = entry.request?.postData?.text ?? '';

    const fp = computeRequestFingerprint(
      {
        method,
        url: rawUrl,
        headers: reqHeaders,
        bodyText: reqBody,
      },
      options?.canonicalizer,
    );

    const respHeaders = harHeadersToRecord(entry.response?.headers);
    delete respHeaders['content-encoding'];
    delete respHeaders['content-length'];
    delete respHeaders['transfer-encoding'];

    const contentType =
      respHeaders['content-type'] ?? entry.response?.content?.mimeType ?? '';
    const rawRespText = entry.response?.content?.text ?? '';
    const rawRespEnc = entry.response?.content?.encoding;
    const decodedText =
      rawRespEnc === 'base64'
        ? Buffer.from(rawRespText, 'base64').toString('utf8')
        : rawRespText;

    const latencyMs = Math.max(0, Math.round((entry.time ?? 0) * 100) / 100);
    const isStream =
      isStreamingContentType(contentType) ||
      (fp.isStreamingRequest && decodedText.includes('data: '));

    const scrubbedReq = {
      method,
      url: scrubber.scrubUrl(rawUrl),
      headers: scrubber.scrubHeaders(reqHeaders),
      bodyText: scrubber.scrubText(reqBody),
    };
    const scrubbedFp: typeof fp = {
      ...fp,
      canonicalUrl: scrubber.scrubUrl(fp.canonicalUrl),
      canonicalBody: scrubber.scrubJsonValue(fp.canonicalBody),
      canonicalBodyText: scrubber.scrubText(fp.canonicalBodyText),
    };
    const scrubbedRespHeaders = scrubber.scrubHeaders(respHeaders);
    const id = `http_${String(idx + 1).padStart(3, '0')}`;
    const recordedAt = entry.startedDateTime || new Date().toISOString();

    if (isStream) {
      const rawFrames = splitHarSseTextIntoFrames(decodedText, latencyMs);
      const scrubbedChunks = scrubber.scrubStreamChunks(rawFrames);
      const reconstructed = reconstructStreamSummary(
        scrubbedChunks,
        contentType || 'text/event-stream',
        fp.dialect,
        fp.model,
      );
      streamsReconstructed++;
      const rec: RecordedHttpInteraction = {
        id,
        kind: 'http-stream',
        recordedAt,
        fingerprint: scrubbedFp,
        request: scrubbedReq,
        response: {
          status: entry.response?.status ?? 200,
          statusText: entry.response?.statusText ?? 'OK',
          headers: scrubbedRespHeaders,
          latencyMs,
          chunks: scrubbedChunks,
          reconstructed,
        },
      };
      cassette.httpInteractions.push(rec);
    } else {
      const isBinary =
        rawRespEnc === 'base64' &&
        (contentType.includes('octet-stream') || contentType.includes('image/'));
      const rec: RecordedHttpInteraction = {
        id,
        kind: 'http-unary',
        recordedAt,
        fingerprint: scrubbedFp,
        request: scrubbedReq,
        response: {
          status: entry.response?.status ?? 200,
          statusText: entry.response?.statusText ?? 'OK',
          headers: scrubbedRespHeaders,
          latencyMs,
          bodyEncoding: isBinary ? 'base64' : 'utf8',
          bodyText: isBinary ? rawRespText : scrubber.scrubText(decodedText),
        },
      };
      cassette.httpInteractions.push(rec);
    }
  });

  return { cassette, safeSlug, streamsReconstructed };
}

export function migratePollyHarFile(
  harFilePath: string,
  outRootDir: string,
  options?: {
    relativeHint?: string;
    canonicalizer?: CanonicalizerOptions;
    scrubber?: ScrubberOptions;
  },
): PollyMigrationItemResult {
  const rawJson = readFileSync(harFilePath, 'utf8');
  const har = JSON.parse(rawJson) as HarArchive;
  const fallback =
    options?.relativeHint ??
    basename(dirname(harFilePath)).replace(/_[0-9a-f]{6,}$/i, '');

  const { cassette, safeSlug, streamsReconstructed } = convertPollyHarObject(
    har,
    fallback || basename(harFilePath, '.har'),
    options,
  );

  const outRel = `${safeSlug}.agentvcr.json`;
  const outputCassettePath = resolveSafeCassettePath(outRel, outRootDir);
  saveCassetteFile(outputCassettePath, cassette);

  return {
    sourceHarPath: harFilePath,
    outputCassettePath,
    interactionsMigrated: cassette.httpInteractions.length,
    streamsReconstructed,
  };
}

function walkHarFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = lstatSync(full);
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      walkHarFiles(full, acc);
    } else if (st.isFile() && entry.toLowerCase().endsWith('.har')) {
      acc.push(full);
    }
  }
  return acc;
}

export function migratePollyDirectory(
  inputDir: string,
  outRootDir: string,
  options?: {
    canonicalizer?: CanonicalizerOptions;
    scrubber?: ScrubberOptions;
  },
): PollyDirectoryMigrationReport {
  const harFiles = walkHarFiles(inputDir);
  const items: PollyMigrationItemResult[] = [];
  const rejectedUnsafePaths: Array<{ sourceHarPath: string; reason: string }> = [];

  for (const harPath of harFiles) {
    const relDir = dirname(relative(inputDir, harPath));
    const hint =
      relDir && relDir !== '.'
        ? relDir
            .split(/[\\/]/)
            .map((seg) => seg.replace(/_[0-9a-f]{6,}$/i, ''))
            .join('/')
        : basename(harPath, '.har');

    try {
      const res = migratePollyHarFile(harPath, outRootDir, {
        ...options,
        relativeHint: hint,
      });
      items.push(res);
    } catch (err) {
      rejectedUnsafePaths.push({
        sourceHarPath: harPath,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return {
    migratedCount: items.length,
    rejectedUnsafePaths,
    items,
  };
}
