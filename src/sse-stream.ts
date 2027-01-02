import type {
  LlmProviderDialect,
  ReconstructedStreamSummary,
  ReplayPacing,
  StreamChunkFrame,
} from './types.js';

/**
 * Streaming SSE & NDJSON Recorder, Multi-Provider Delta Reconstructor, and
 * Deterministic Paced Replayer (`ReadableStream<Uint8Array>` + Node chunk emitter).
 */

export function isStreamingContentType(contentType: string | undefined | null): boolean {
  if (!contentType) return false;
  const lower = contentType.toLowerCase();
  return (
    lower.includes('text/event-stream') ||
    lower.includes('application/x-ndjson') ||
    lower.includes('application/ndjson') ||
    lower.includes('application/jsonl')
  );
}

interface ParsedSseEvent {
  event: string;
  data: string;
  id?: string;
}

export function parseSseEventsFromText(fullText: string): ParsedSseEvent[] {
  const normalized = fullText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const blocks = normalized.split('\n\n');
  const events: ParsedSseEvent[] = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = 'message';
    let id: string | undefined;
    const dataLines: string[] = [];

    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue;
      const colon = line.indexOf(':');
      const field = colon >= 0 ? line.slice(0, colon) : line;
      let val = colon >= 0 ? line.slice(colon + 1) : '';
      if (val.startsWith(' ')) val = val.slice(1);

      if (field === 'event') eventName = val;
      else if (field === 'data') dataLines.push(val);
      else if (field === 'id') id = val;
    }

    if (dataLines.length > 0) {
      events.push({
        event: eventName,
        data: dataLines.join('\n'),
        ...(id !== undefined ? { id } : {}),
      });
    }
  }
  return events;
}

/**
 * Reconstructs human-readable assistant text, streamed tool-call JSON arguments,
 * reasoning deltas, token usage, TTFT, and total stream time across OpenAI Chat,
 * OpenAI Responses, Anthropic Messages, and Google Gemini SSE/NDJSON streams.
 */
export function reconstructStreamSummary(
  chunks: StreamChunkFrame[],
  contentType: string,
  dialect: LlmProviderDialect,
  fallbackModel: string | null,
): ReconstructedStreamSummary {
  const fullText = chunks
    .map((c) => (c.encoding === 'base64' ? Buffer.from(c.data, 'base64').toString('utf8') : c.data))
    .join('');

  const ttftMs = chunks.length > 0 ? Math.round(chunks[0]!.offsetMs * 100) / 100 : 0;
  const totalStreamMs =
    chunks.length > 0
      ? Math.round(chunks.reduce((acc, c) => acc + c.offsetMs, 0) * 100) / 100
      : 0;

  const isSse =
    contentType.toLowerCase().includes('text/event-stream') ||
    /(?:^|\r?\n)(?:event|data):\s/.test(fullText);
  const protocol: ReconstructedStreamSummary['protocol'] = isSse
    ? 'sse'
    : contentType.toLowerCase().includes('ndjson') || contentType.toLowerCase().includes('jsonl')
      ? 'ndjson'
      : 'raw-chunks';

  let provider: string | null = null;
  let model: string | null = fallbackModel;
  let assembledText = '';
  let reasoningText = '';
  const usage: NonNullable<ReconstructedStreamSummary['usage']> = {};

  // Accumulate streamed tool calls by index or content_block index
  const toolAccum = new Map<string, { id?: string; name: string; args: string }>();

  const jsonPayloads: Array<{ eventName: string; obj: Record<string, unknown> }> = [];
  if (isSse) {
    const events = parseSseEventsFromText(fullText);
    for (const ev of events) {
      if (ev.data.trim() === '[DONE]') continue;
      try {
        const obj = JSON.parse(ev.data) as Record<string, unknown>;
        jsonPayloads.push({ eventName: ev.event, obj });
      } catch {
        // non-JSON SSE payload; append verbatim if plain text
      }
    }
  } else {
    for (const line of fullText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed) as Record<string, unknown>;
        jsonPayloads.push({ eventName: 'ndjson', obj });
      } catch {
        // ignore non-JSON line
      }
    }
  }

  for (const { obj } of jsonPayloads) {
    if (typeof obj.model === 'string' && !model) {
      model = obj.model;
    }

    // 1. OpenAI Chat Completions (`choices[0].delta`)
    if (Array.isArray(obj.choices)) {
      provider = provider ?? 'openai';
      for (const ch of obj.choices as Array<Record<string, unknown>>) {
        const delta = (ch.delta ?? ch.message) as Record<string, unknown> | undefined;
        if (!delta) continue;
        if (typeof delta.content === 'string') {
          assembledText += delta.content;
        }
        if (typeof delta.reasoning_content === 'string') {
          reasoningText += delta.reasoning_content;
        }
        if (Array.isArray(delta.tool_calls)) {
          for (const tc of delta.tool_calls as Array<Record<string, unknown>>) {
            const key = `oai_${String(tc.index ?? 0)}`;
            const cur = toolAccum.get(key) ?? { name: '', args: '' };
            if (typeof tc.id === 'string') cur.id = tc.id;
            const fn = tc.function as Record<string, unknown> | undefined;
            if (fn) {
              if (typeof fn.name === 'string') cur.name += fn.name;
              if (typeof fn.arguments === 'string') cur.args += fn.arguments;
            }
            toolAccum.set(key, cur);
          }
        }
      }
    }

    // 2. OpenAI Responses API (`response.output_text.delta` / `response.completed`)
    if (typeof obj.type === 'string' && obj.type.startsWith('response.')) {
      provider = provider ?? 'openai';
      if (obj.type === 'response.output_text.delta' && typeof obj.delta === 'string') {
        assembledText += obj.delta;
      }
      if (obj.type === 'response.function_call_arguments.delta' && typeof obj.delta === 'string') {
        const key = `resp_${String(obj.item_id ?? obj.output_index ?? 0)}`;
        const cur = toolAccum.get(key) ?? { name: String(obj.name ?? 'function'), args: '' };
        cur.args += obj.delta;
        toolAccum.set(key, cur);
      }
      if (obj.response && typeof obj.response === 'object') {
        const rObj = obj.response as Record<string, unknown>;
        if (typeof rObj.model === 'string') model = rObj.model;
        if (rObj.usage && typeof rObj.usage === 'object') {
          const u = rObj.usage as Record<string, number>;
          if (typeof u.input_tokens === 'number') usage.inputTokens = u.input_tokens;
          if (typeof u.output_tokens === 'number') usage.outputTokens = u.output_tokens;
        }
      }
    }

    // 3. Anthropic Messages SSE (`message_start`, `content_block_start`, `content_block_delta`, `message_delta`)
    if (
      obj.type === 'message_start' ||
      obj.type === 'content_block_start' ||
      obj.type === 'content_block_delta' ||
      obj.type === 'message_delta'
    ) {
      provider = 'anthropic';
      if (obj.type === 'message_start' && obj.message && typeof obj.message === 'object') {
        const msg = obj.message as Record<string, unknown>;
        if (typeof msg.model === 'string') model = msg.model;
        const u = msg.usage as Record<string, number> | undefined;
        if (u) {
          if (typeof u.input_tokens === 'number') {
            usage.inputTokens =
              u.input_tokens +
              (u.cache_read_input_tokens ?? 0) +
              (u.cache_creation_input_tokens ?? 0);
          }
          if (typeof u.cache_read_input_tokens === 'number') {
            usage.cachedInputTokens = u.cache_read_input_tokens;
          }
          if (typeof u.output_tokens === 'number') usage.outputTokens = u.output_tokens;
        }
      }
      if (obj.type === 'content_block_start' && obj.content_block && typeof obj.content_block === 'object') {
        const cb = obj.content_block as Record<string, unknown>;
        if (cb.type === 'tool_use') {
          const key = `anth_${String(obj.index ?? 0)}`;
          toolAccum.set(key, {
            id: typeof cb.id === 'string' ? cb.id : undefined,
            name: String(cb.name ?? ''),
            args: '',
          });
        }
      }
      if (obj.type === 'content_block_delta' && obj.delta && typeof obj.delta === 'object') {
        const d = obj.delta as Record<string, unknown>;
        if (d.type === 'text_delta' && typeof d.text === 'string') {
          assembledText += d.text;
        } else if (d.type === 'thinking_delta' && typeof d.thinking === 'string') {
          reasoningText += d.thinking;
        } else if (d.type === 'input_json_delta' && typeof d.partial_json === 'string') {
          const key = `anth_${String(obj.index ?? 0)}`;
          const cur = toolAccum.get(key) ?? { name: 'tool_use', args: '' };
          cur.args += d.partial_json;
          toolAccum.set(key, cur);
        }
      }
      if (obj.type === 'message_delta' && obj.usage && typeof obj.usage === 'object') {
        const u = obj.usage as Record<string, number>;
        if (typeof u.output_tokens === 'number') usage.outputTokens = u.output_tokens;
      }
    }

    // 4. Google Gemini (`candidates[0].content.parts`)
    if (Array.isArray(obj.candidates)) {
      provider = 'google';
      for (const cand of obj.candidates as Array<Record<string, unknown>>) {
        const content = cand.content as Record<string, unknown> | undefined;
        if (content && Array.isArray(content.parts)) {
          for (const part of content.parts as Array<Record<string, unknown>>) {
            if (typeof part.text === 'string') assembledText += part.text;
            if (part.functionCall && typeof part.functionCall === 'object') {
              const fc = part.functionCall as Record<string, unknown>;
              const key = `gem_${toolAccum.size}`;
              toolAccum.set(key, {
                name: String(fc.name ?? 'function'),
                args: JSON.stringify(fc.args ?? {}),
              });
            }
          }
        }
      }
      if (obj.usageMetadata && typeof obj.usageMetadata === 'object') {
        const u = obj.usageMetadata as Record<string, number>;
        if (typeof u.promptTokenCount === 'number') usage.inputTokens = u.promptTokenCount;
        if (typeof u.candidatesTokenCount === 'number') usage.outputTokens = u.candidatesTokenCount;
        if (typeof u.cachedContentTokenCount === 'number') {
          usage.cachedInputTokens = u.cachedContentTokenCount;
        }
      }
    }

    // Generic OpenAI stream usage chunk
    if (obj.usage && typeof obj.usage === 'object' && provider === 'openai') {
      const u = obj.usage as Record<string, unknown>;
      if (typeof u.prompt_tokens === 'number') usage.inputTokens = u.prompt_tokens;
      if (typeof u.completion_tokens === 'number') usage.outputTokens = u.completion_tokens;
      const pDet = u.prompt_tokens_details as Record<string, number> | undefined;
      if (typeof pDet?.cached_tokens === 'number') usage.cachedInputTokens = pDet.cached_tokens;
      const cDet = u.completion_tokens_details as Record<string, number> | undefined;
      if (typeof cDet?.reasoning_tokens === 'number') usage.reasoningTokens = cDet.reasoning_tokens;
    }
  }

  if (!provider && dialect !== 'generic-http') {
    provider = dialect.split('-')[0] ?? null;
  }

  return {
    protocol,
    provider,
    model,
    eventCount: jsonPayloads.length || chunks.length,
    ttftMs,
    totalStreamMs,
    assembledText,
    ...(reasoningText ? { reasoningText } : {}),
    toolCalls: [...toolAccum.values()].map((t) => ({
      ...(t.id ? { id: t.id } : {}),
      name: t.name,
      argumentsJson: t.args || '{}',
    })),
    ...(Object.keys(usage).length > 0 ? { usage } : {}),
  };
}

/**
 * Tees a live WHATWG `ReadableStream<Uint8Array>`, forwarding bytes immediately to the
 * caller while capturing exact inter-chunk millisecond deltas and invoking `onComplete`
 * once the stream finishes.
 */
export function teeAndCaptureWebStream(
  liveStream: ReadableStream<Uint8Array>,
  startedAtPerfMs: number,
  onComplete: (chunks: StreamChunkFrame[]) => void,
  options?: { binary?: boolean },
): ReadableStream<Uint8Array> {
  const isBinary = options?.binary ?? false;
  const reader = liveStream.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });
  const frames: StreamChunkFrame[] = [];
  let lastTick = startedAtPerfMs;
  let finalized = false;

  const finalize = () => {
    if (finalized) return;
    finalized = true;
    if (!isBinary) {
      const tail = decoder.decode();
      if (tail.length > 0) {
        frames.push({ offsetMs: 0, encoding: 'utf8', data: tail });
      }
    }
    onComplete(frames);
  };

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await reader.read();
        if (done) {
          finalize();
          controller.close();
          return;
        }
        const now = performance.now();
        const offsetMs = Math.max(0, Math.round((now - lastTick) * 100) / 100);
        lastTick = now;

        if (isBinary) {
          if (value.byteLength > 0) {
            frames.push({
              offsetMs,
              encoding: 'base64',
              data: Buffer.from(value).toString('base64'),
            });
          }
        } else {
          const decodedText = decoder.decode(value, { stream: true });
          if (decodedText.length > 0) {
            frames.push({
              offsetMs,
              encoding: 'utf8',
              data: decodedText,
            });
          }
        }
        controller.enqueue(value);
      } catch (err) {
        finalize();
        controller.error(err);
      }
    },
    async cancel(reason) {
      finalize();
      await reader.cancel(reason);
    },
  });
}

export function computeReplayDelayMs(offsetMs: number, pacing: ReplayPacing): number {
  if (pacing === 'instant') return 0;
  if (pacing === 'realtime') return Math.max(0, offsetMs);
  const speedup = Math.max(0.1, pacing.speedup);
  return Math.max(0, offsetMs / speedup);
}

/**
 * Creates a deterministic WHATWG `ReadableStream<Uint8Array>` from recorded `StreamChunkFrame[]`,
 * honoring `ReplayPacing` and `AbortSignal` mid-stream aborts.
 */
export function createReplayedWebStream(
  chunks: StreamChunkFrame[],
  pacing: ReplayPacing = 'instant',
  signal?: AbortSignal | null,
): ReadableStream<Uint8Array> {
  let idx = 0;

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (signal?.aborted) {
        controller.error(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
        return;
      }
      if (idx >= chunks.length) {
        controller.close();
        return;
      }

      const frame = chunks[idx++]!;
      const delayMs = computeReplayDelayMs(frame.offsetMs, pacing);

      if (delayMs > 0) {
        await new Promise<void>((resolveDelay, rejectDelay) => {
          const timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolveDelay();
          }, delayMs);
          const onAbort = () => {
            clearTimeout(timer);
            rejectDelay(
              signal?.reason ?? new DOMException('The operation was aborted.', 'AbortError'),
            );
          };
          signal?.addEventListener('abort', onAbort, { once: true });
        });
      } else {
        // Yield a microtask so event-stream consumers receive genuine async chunk boundaries
        await Promise.resolve();
      }

      if (signal?.aborted) {
        controller.error(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
        return;
      }

      const bytes =
        frame.encoding === 'base64'
          ? new Uint8Array(Buffer.from(frame.data, 'base64'))
          : new TextEncoder().encode(frame.data);
      controller.enqueue(bytes);
    },
  });
}
