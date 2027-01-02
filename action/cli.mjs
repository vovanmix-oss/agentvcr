#!/usr/bin/env node

// src/cli.ts
import { mkdirSync as mkdirSync3, realpathSync as realpathSync2, writeFileSync as writeFileSync2 } from "node:fs";
import { dirname as dirname4, resolve as resolve2 } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// src/cassette-diff.ts
function summarizeResponseOutput(entry) {
  if (entry.response.reconstructed) {
    const r = entry.response.reconstructed;
    const tools = r.toolCalls.map((t) => `${t.name}(${t.argumentsJson})`).join(", ");
    return [r.assembledText, tools ? `[tools: ${tools}]` : ""].filter(Boolean).join(" ").trim();
  }
  return (entry.response.bodyText ?? "").slice(0, 300);
}
function compareCassettes(base, head) {
  const baseByHash = /* @__PURE__ */ new Map();
  for (const h of base.httpInteractions) {
    if (!baseByHash.has(h.fingerprint.hash)) {
      baseByHash.set(h.fingerprint.hash, h);
    }
  }
  const headByHash = /* @__PURE__ */ new Map();
  for (const h of head.httpInteractions) {
    if (!headByHash.has(h.fingerprint.hash)) {
      headByHash.set(h.fingerprint.hash, h);
    }
  }
  const allHashes = [.../* @__PURE__ */ new Set([...baseByHash.keys(), ...headByHash.keys()])];
  const httpDiffs = [];
  let addedCount = 0;
  let removedCount = 0;
  let responseChangedCount = 0;
  let unchangedCount = 0;
  for (const hash of allHashes) {
    const b = baseByHash.get(hash);
    const h = headByHash.get(hash);
    if (!b && h) {
      addedCount++;
      httpDiffs.push({
        hash,
        status: "added",
        method: h.request.method,
        url: h.request.url,
        model: h.fingerprint.model,
        headOutputPreview: summarizeResponseOutput(h)
      });
    } else if (b && !h) {
      removedCount++;
      httpDiffs.push({
        hash,
        status: "removed",
        method: b.request.method,
        url: b.request.url,
        model: b.fingerprint.model,
        baseOutputPreview: summarizeResponseOutput(b)
      });
    } else if (b && h) {
      const bOut = summarizeResponseOutput(b);
      const hOut = summarizeResponseOutput(h);
      const changed = bOut !== hOut || b.response.status !== h.response.status;
      if (changed) responseChangedCount++;
      else unchangedCount++;
      httpDiffs.push({
        hash,
        status: changed ? "response-changed" : "unchanged",
        method: h.request.method,
        url: h.request.url,
        model: h.fingerprint.model,
        baseOutputPreview: bOut,
        headOutputPreview: hOut,
        latencyDeltaMs: Math.round((h.response.latencyMs - b.response.latencyMs) * 100) / 100
      });
    }
  }
  const baseMcp = new Map(base.mcpExchanges.map((m) => [`${m.method}:${m.canonicalParamsHash}`, m]));
  const headMcp = new Map(head.mcpExchanges.map((m) => [`${m.method}:${m.canonicalParamsHash}`, m]));
  const allMcpKeys = [.../* @__PURE__ */ new Set([...baseMcp.keys(), ...headMcp.keys()])];
  const mcpDiffs = [];
  for (const key of allMcpKeys) {
    const b = baseMcp.get(key);
    const h = headMcp.get(key);
    if (!b && h) {
      addedCount++;
      mcpDiffs.push({ method: h.method, hash: h.canonicalParamsHash, status: "added" });
    } else if (b && !h) {
      removedCount++;
      mcpDiffs.push({ method: b.method, hash: b.canonicalParamsHash, status: "removed" });
    } else if (b && h) {
      const same = JSON.stringify(b.response?.result) === JSON.stringify(h.response?.result);
      if (same) unchangedCount++;
      else responseChangedCount++;
      mcpDiffs.push({
        method: h.method,
        hash: h.canonicalParamsHash,
        status: same ? "unchanged" : "response-changed"
      });
    }
  }
  return {
    baseName: base.name,
    headName: head.name,
    baseHttpCount: base.httpInteractions.length,
    headHttpCount: head.httpInteractions.length,
    baseMcpCount: base.mcpExchanges.length,
    headMcpCount: head.mcpExchanges.length,
    addedCount,
    removedCount,
    responseChangedCount,
    unchangedCount,
    httpDiffs,
    mcpDiffs
  };
}
function formatCassetteComparisonMarkdown(report) {
  const lines = [
    `## AgentVCR Cassette Diff: \`${report.baseName}\` -> \`${report.headName}\``,
    "",
    `- **HTTP/SSE Interactions:** ${report.baseHttpCount} -> ${report.headHttpCount}`,
    `- **MCP JSON-RPC Exchanges:** ${report.baseMcpCount} -> ${report.headMcpCount}`,
    `- **Summary:** +${report.addedCount} added, -${report.removedCount} removed, ~${report.responseChangedCount} changed, =${report.unchangedCount} unchanged`,
    ""
  ];
  for (const d of report.httpDiffs) {
    if (d.status === "unchanged") continue;
    lines.push(`- **[${d.status.toUpperCase()}]** \`${d.method} ${d.url}\`${d.model ? ` (${d.model})` : ""}`);
    if (d.baseOutputPreview) lines.push(`  - Base: ${d.baseOutputPreview.slice(0, 140)}`);
    if (d.headOutputPreview) lines.push(`  - Head: ${d.headOutputPreview.slice(0, 140)}`);
  }
  return lines.join("\n") + "\n";
}

// src/html-timeline.ts
function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function safeJson(data) {
  return JSON.stringify(data).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
}
function renderCassetteHtmlTimeline(cassette) {
  const title = escapeHtml(`AgentVCR Cassette Inspector \u2014 ${cassette.name}`);
  const payload = safeJson(cassette);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${title}</title>
<style>
  :root {
    --bg: #0c1018;
    --panel: #151c2a;
    --panel-alt: #1d2638;
    --border: #2a3750;
    --text: #e8eef8;
    --muted: #95a7c2;
    --sse: #38bdf8;
    --unary: #10b981;
    --mcp: #c084fc;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; }
  header {
    padding: 14px 22px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  header h1 { margin: 0; font-size: 17px; }
  .pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
  }
  .pill-sse { background: rgba(56,189,248,0.16); color: var(--sse); }
  .pill-unary { background: rgba(16,185,129,0.16); color: var(--unary); }
  .pill-mcp { background: rgba(192,132,252,0.16); color: var(--mcp); }
  .layout {
    display: grid;
    grid-template-columns: 380px 1fr;
    gap: 14px;
    padding: 16px 22px;
    min-height: calc(100vh - 64px);
  }
  @media (max-width: 960px) { .layout { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .entry-row {
    padding: 11px 14px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .entry-row:hover { background: rgba(255,255,255,0.04); }
  .entry-row.active { background: rgba(56,189,248,0.13); border-left: 3px solid var(--sse); }
  .code-block {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 11px 13px;
    font-family: var(--mono);
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
    margin-top: 8px;
  }
</style>
</head>
<body>
<header>
  <h1>${title}</h1>
  <div id="summary-badges"></div>
</header>
<main class="layout">
  <aside class="card" id="entry-list"></aside>
  <section class="card" style="padding:16px" id="detail-view"></section>
</main>
<script id="cassette-json" type="application/json">${payload}</script>
<script>
(function() {
  const cas = JSON.parse(document.getElementById('cassette-json').textContent);
  const items = [
    ...(cas.httpInteractions || []).map(h => ({ type: h.kind, data: h })),
    ...(cas.mcpExchanges || []).map(m => ({ type: 'mcp', data: m }))
  ];
  let selected = 0;

  function esc(s) {
    const d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  document.getElementById('summary-badges').innerHTML =
    '<span class="pill pill-sse">' + (cas.httpInteractions || []).length + ' HTTP/SSE</span> ' +
    '<span class="pill pill-mcp">' + (cas.mcpExchanges || []).length + ' MCP JSON-RPC</span>';

  function renderList() {
    const el = document.getElementById('entry-list');
    if (items.length === 0) {
      el.innerHTML = '<div style="padding:16px;color:var(--muted)">Empty cassette.</div>';
      return;
    }
    el.innerHTML = items.map((it, idx) => {
      if (it.type === 'mcp') {
        return '<div class="entry-row ' + (idx === selected ? 'active' : '') + '" data-idx="' + idx + '">' +
          '<div><span class="pill pill-mcp">MCP ' + esc(it.data.transport) + '</span> <strong>' + esc(it.data.method) + '</strong></div>' +
          '<div style="font-size:11px;color:var(--muted);margin-top:4px;font-family:var(--mono)">' + esc(it.data.id) + ' \xB7 ' + Math.round(it.data.durationMs) + 'ms</div>' +
        '</div>';
      }
      const h = it.data;
      const pill = h.kind === 'http-stream' ? '<span class="pill pill-sse">SSE STREAM</span>' : '<span class="pill pill-unary">HTTP ' + h.response.status + '</span>';
      return '<div class="entry-row ' + (idx === selected ? 'active' : '') + '" data-idx="' + idx + '">' +
        '<div>' + pill + ' <strong>' + esc(h.request.method) + '</strong></div>' +
        '<div style="font-size:11px;color:var(--muted);margin-top:4px;font-family:var(--mono);word-break:break-all">' + esc(h.request.url) + '</div>' +
      '</div>';
    }).join('');
    el.querySelectorAll('.entry-row').forEach(node => {
      node.addEventListener('click', () => {
        selected = Number(node.getAttribute('data-idx'));
        renderList();
        renderDetail();
      });
    });
  }

  function renderDetail() {
    const it = items[selected];
    const el = document.getElementById('detail-view');
    if (!it) {
      el.innerHTML = '';
      return;
    }
    if (it.type === 'mcp') {
      const m = it.data;
      el.innerHTML = '<h3>MCP Exchange \xB7 ' + esc(m.method) + '</h3>' +
        '<div><strong>Request JSON-RPC</strong><div class="code-block">' + esc(JSON.stringify(m.request, null, 2)) + '</div></div>' +
        (m.notifications && m.notifications.length ? '<div style="margin-top:12px"><strong>Server Notifications (' + m.notifications.length + ')</strong><div class="code-block">' + esc(JSON.stringify(m.notifications, null, 2)) + '</div></div>' : '') +
        '<div style="margin-top:12px"><strong>Response JSON-RPC</strong><div class="code-block">' + esc(JSON.stringify(m.response, null, 2)) + '</div></div>';
      return;
    }
    const h = it.data;
    let html = '<h3>' + esc(h.request.method) + ' ' + esc(h.request.url) + '</h3>' +
      '<div style="font-family:var(--mono);font-size:12px;color:var(--muted)">Fingerprint: ' + esc(h.fingerprint.hash.slice(0, 20)) + ' \xB7 Dialect: ' + esc(h.fingerprint.dialect) + (h.fingerprint.model ? ' \xB7 Model: ' + esc(h.fingerprint.model) : '') + '</div>';

    if (h.response.reconstructed) {
      const r = h.response.reconstructed;
      html += '<div style="margin-top:14px"><strong>Reconstructed Stream Output (' + (h.response.chunks || []).length + ' chunks \xB7 TTFT ' + r.ttftMs + 'ms \xB7 Total ' + r.totalStreamMs + 'ms)</strong>' +
        '<div class="code-block">' + esc(r.assembledText || JSON.stringify(r.toolCalls, null, 2)) + '</div></div>';
    } else if (h.response.bodyText) {
      html += '<div style="margin-top:14px"><strong>Response Body</strong><div class="code-block">' + esc(h.response.bodyText) + '</div></div>';
    }
    html += '<div style="margin-top:14px"><strong>Canonicalized Request Body</strong><div class="code-block">' + esc(JSON.stringify(h.fingerprint.canonicalBody, null, 2)) + '</div></div>';
    el.innerHTML = html;
  }

  renderList();
  renderDetail();
})();
</script>
</body>
</html>
`;
}

// src/http-interceptor.ts
import { EventEmitter } from "node:events";
import { existsSync as existsSync2, mkdirSync as mkdirSync2, readFileSync, writeFileSync } from "node:fs";
import http, {
  createServer
} from "node:http";
import https from "node:https";
import { basename, dirname as dirname2 } from "node:path";
import { PassThrough } from "node:stream";

// src/canonicalizer.ts
import { createHash } from "node:crypto";
var DEFAULT_IGNORED_QUERY_PARAMS = /* @__PURE__ */ new Set([
  "key",
  "api_key",
  "apikey",
  "token",
  "access_token",
  "sig",
  "signature",
  "_t",
  "timestamp"
]);
var DEFAULT_IGNORED_JSON_PATHS = /* @__PURE__ */ new Set([
  "metadata.trace_id",
  "metadata.run_id",
  "metadata.request_id",
  "safety_identifier",
  "safetyIdentifier",
  "prompt_cache_key"
]);
function defineSafeProp(target, key, value) {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true
  });
}
function compareCodePointOrder(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
function detectLlmDialect(urlStr, parsedBody) {
  let pathname = urlStr;
  try {
    pathname = new URL(urlStr, "http://agentvcr.local").pathname;
  } catch {
  }
  const lower = pathname.toLowerCase();
  if (lower.endsWith("/chat/completions")) return "openai-chat";
  if (lower.endsWith("/responses")) return "openai-responses";
  if (lower.endsWith("/embeddings")) return "openai-embeddings";
  if (lower.endsWith("/v1/messages") || lower.endsWith("/messages")) {
    if (parsedBody && typeof parsedBody === "object" && "max_tokens" in parsedBody) {
      return "anthropic-messages";
    }
  }
  if (lower.includes(":generatecontent") || lower.includes(":streamgeneratecontent")) {
    return "gemini-generate";
  }
  if (parsedBody && typeof parsedBody === "object" && parsedBody.jsonrpc === "2.0") {
    return "mcp-jsonrpc";
  }
  return "generic-http";
}
function canonicalizeUrl(rawUrl, options = {}) {
  const scope = options.urlMatchScope ?? "full";
  const ignored = /* @__PURE__ */ new Set([
    ...DEFAULT_IGNORED_QUERY_PARAMS,
    ...(options.ignoreQueryParams ?? []).map((p) => p.toLowerCase())
  ]);
  const trimmed = rawUrl.trim();
  const isRelative = trimmed.startsWith("/");
  try {
    const u = isRelative ? new URL(trimmed, "http://agentvcr.local") : new URL(trimmed);
    if (scope === "pathname-only") {
      return u.pathname;
    }
    const pairs = [];
    for (const [k, v] of u.searchParams.entries()) {
      if (!ignored.has(k.toLowerCase())) {
        pairs.push([k, v]);
      }
    }
    pairs.sort(
      (a, b) => a[0] === b[0] ? compareCodePointOrder(a[1], b[1]) : compareCodePointOrder(a[0], b[0])
    );
    const qs = pairs.length > 0 ? "?" + pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&") : "";
    if (scope === "pathname-and-query" || isRelative) {
      return `${u.pathname}${qs}`;
    }
    return `${u.protocol}//${u.host.toLowerCase()}${u.pathname}${qs}`;
  } catch {
    if (scope === "pathname-only") {
      const qIdx = trimmed.indexOf("?");
      return qIdx >= 0 ? trimmed.slice(0, qIdx) : trimmed;
    }
    return trimmed;
  }
}
function applyVolatileTextPatterns(text, patterns) {
  if (!patterns || patterns.length === 0) return text;
  let out = text;
  for (const item of patterns) {
    out = out.replace(item.pattern, item.replacement ?? "<VOLATILE>");
  }
  return out;
}
function alphaRenameToolCallIds(root) {
  const idMap = /* @__PURE__ */ new Map();
  const mapId = (rawId) => {
    const existing = idMap.get(rawId);
    if (existing) return existing;
    const next = `$TOOL_CALL_${idMap.size}`;
    idMap.set(rawId, next);
    return next;
  };
  const transform = (node) => {
    if (node === null || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map(transform);
    const rec = node;
    const out = {};
    for (const [k, v] of Object.entries(rec)) {
      if ((k === "tool_call_id" || k === "tool_use_id" || k === "call_id") && typeof v === "string" && v.length > 0) {
        defineSafeProp(out, k, mapId(v));
      } else if (k === "id" && typeof v === "string" && (rec.type === "tool_use" || rec.type === "function" || rec.type === "function_call" || v.startsWith("call_") || v.startsWith("toolu_"))) {
        defineSafeProp(out, k, mapId(v));
      } else {
        defineSafeProp(out, k, transform(v));
      }
    }
    return out;
  };
  return transform(root);
}
function isIgnoredJsonPath(fullPath, key, ignoredPaths) {
  if (ignoredPaths.has(fullPath)) return true;
  if (ignoredPaths.has(`*.${key}`)) return true;
  return false;
}
function stripAndSortJson(node, pathPrefix, ignoredPaths, volatilePatterns) {
  if (typeof node === "string") {
    return applyVolatileTextPatterns(node, volatilePatterns);
  }
  if (typeof node === "number") {
    return Object.is(node, -0) ? 0 : node;
  }
  if (node === null || typeof node !== "object") {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item) => stripAndSortJson(item, pathPrefix, ignoredPaths, volatilePatterns));
  }
  const rec = node;
  const sortedKeys = Object.keys(rec).sort(compareCodePointOrder);
  const out = {};
  for (const key of sortedKeys) {
    const fullPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    if (isIgnoredJsonPath(fullPath, key, ignoredPaths)) {
      continue;
    }
    if (!pathPrefix && key === "id" && rec.jsonrpc === "2.0") {
      continue;
    }
    const val = rec[key];
    if (val === void 0) continue;
    defineSafeProp(out, key, stripAndSortJson(val, fullPath, ignoredPaths, volatilePatterns));
  }
  return out;
}
function extractModelAndStreamFlag(dialect, urlStr, parsedBody) {
  let model = null;
  let isStreamingRequest = false;
  if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
    const rec = parsedBody;
    if (typeof rec.model === "string") model = rec.model;
    if (rec.stream === true) isStreamingRequest = true;
  }
  if (dialect === "gemini-generate") {
    const m = /\/models\/([^/:?]+):(stream)?generateContent/i.exec(urlStr);
    if (m?.[1] && !model) model = m[1];
    if (m?.[2]) isStreamingRequest = true;
    if (urlStr.toLowerCase().includes("alt=sse")) isStreamingRequest = true;
  }
  return { model, isStreamingRequest };
}
function computeRequestFingerprint(input, options = {}) {
  const method = options.matchMethod ?? true ? input.method.toUpperCase() : "ANY";
  const canonicalUrl = canonicalizeUrl(input.url, options);
  const canonicalHeaders = {};
  if (options.matchHeaders && options.matchHeaders.length > 0 && input.headers) {
    const lowerMap = /* @__PURE__ */ Object.create(null);
    for (const [hk, hv] of Object.entries(input.headers)) {
      lowerMap[hk.toLowerCase()] = hv.trim();
    }
    for (const wanted of [...options.matchHeaders].map((h) => h.toLowerCase()).sort(compareCodePointOrder)) {
      if (lowerMap[wanted] !== void 0) {
        defineSafeProp(canonicalHeaders, wanted, lowerMap[wanted]);
      }
    }
  }
  const rawBody = input.bodyText ?? "";
  let parsedBody = void 0;
  let isJson = false;
  if (rawBody.trim().length > 0) {
    try {
      parsedBody = JSON.parse(rawBody);
      isJson = true;
    } catch {
      parsedBody = applyVolatileTextPatterns(rawBody, options.volatileTextPatterns);
    }
  }
  const dialect = detectLlmDialect(input.url, isJson ? parsedBody : void 0);
  const { model, isStreamingRequest } = extractModelAndStreamFlag(
    dialect,
    input.url,
    isJson ? parsedBody : void 0
  );
  const ignoredPaths = /* @__PURE__ */ new Set([...DEFAULT_IGNORED_JSON_PATHS, ...options.ignoreJsonPaths ?? []]);
  let canonicalBody = "";
  let canonicalBodyText = "";
  if (isJson) {
    const idNormalized = options.normalizeToolCallIds ?? true ? alphaRenameToolCallIds(parsedBody) : parsedBody;
    canonicalBody = stripAndSortJson(idNormalized, "", ignoredPaths, options.volatileTextPatterns);
    canonicalBodyText = JSON.stringify(canonicalBody);
  } else if (typeof parsedBody === "string") {
    canonicalBody = parsedBody;
    canonicalBodyText = parsedBody;
  }
  const hashPayload = JSON.stringify({
    method,
    url: canonicalUrl,
    headers: canonicalHeaders,
    body: canonicalBody
  });
  const hash = createHash("sha256").update(hashPayload).digest("hex");
  return {
    hash,
    dialect,
    method,
    canonicalUrl,
    model,
    isStreamingRequest,
    canonicalHeaders,
    canonicalBody,
    canonicalBodyText
  };
}
function collectJsonDiffs(expected, actual, pathStr, diffs, maxDiffs = 8) {
  if (diffs.length >= maxDiffs) return;
  if (Object.is(expected, actual)) return;
  if (expected === null || actual === null || typeof expected !== "object" || typeof actual !== "object" || Array.isArray(expected) !== Array.isArray(actual)) {
    const expPreview = JSON.stringify(expected)?.slice(0, 80) ?? "undefined";
    const actPreview = JSON.stringify(actual)?.slice(0, 80) ?? "undefined";
    diffs.push(`${pathStr || "body"}: recorded ${expPreview} != actual ${actPreview}`);
    return;
  }
  if (Array.isArray(expected) && Array.isArray(actual)) {
    if (expected.length !== actual.length) {
      diffs.push(`${pathStr || "body"}.length: recorded ${expected.length} != actual ${actual.length}`);
    }
    const len = Math.min(expected.length, actual.length);
    for (let i = 0; i < len; i++) {
      collectJsonDiffs(expected[i], actual[i], `${pathStr}[${i}]`, diffs, maxDiffs);
      if (diffs.length >= maxDiffs) return;
    }
    return;
  }
  const expObj = expected;
  const actObj = actual;
  const allKeys = [.../* @__PURE__ */ new Set([...Object.keys(expObj), ...Object.keys(actObj)])].sort(compareCodePointOrder);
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
function tokenJaccardSimilarity(a, b) {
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
function explainClosestMatchDrift(liveFp, candidates) {
  if (candidates.length === 0) return null;
  let best = null;
  let bestScore = -1;
  for (const entry of candidates) {
    let score = 0;
    if (entry.fingerprint.method === liveFp.method) score += 0.2;
    if (entry.fingerprint.canonicalUrl === liveFp.canonicalUrl) {
      score += 0.35;
    } else if (canonicalizeUrl(entry.request.url, { urlMatchScope: "pathname-only" }) === canonicalizeUrl(liveFp.canonicalUrl, { urlMatchScope: "pathname-only" })) {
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
  const differences = [];
  if (best.fingerprint.method !== liveFp.method) {
    differences.push(`HTTP method: recorded ${best.fingerprint.method} != actual ${liveFp.method}`);
  }
  if (best.fingerprint.canonicalUrl !== liveFp.canonicalUrl) {
    differences.push(
      `Canonical URL: recorded "${best.fingerprint.canonicalUrl}" != actual "${liveFp.canonicalUrl}"`
    );
  }
  collectJsonDiffs(best.fingerprint.canonicalBody, liveFp.canonicalBody, "body", differences, 8);
  return {
    entryId: best.id,
    similarityScore: Math.round(bestScore * 100) / 100,
    method: best.request.method,
    url: best.request.url,
    model: best.fingerprint.model,
    differences
  };
}
function formatDriftErrorMessage(liveFp, cassettePath, candidates) {
  const lines = [
    `[AgentVCR] Strict replay cache miss for ${liveFp.method} ${liveFp.canonicalUrl}${liveFp.model ? ` (model=${liveFp.model})` : ""}`,
    `  Cassette: ${cassettePath} (${candidates.length} recorded interaction(s))`,
    `  Fingerprint: ${liveFp.hash.slice(0, 16)}`
  ];
  const diag = explainClosestMatchDrift(liveFp, candidates);
  if (diag) {
    lines.push(
      `  Closest recorded entry: ${diag.entryId} (${Math.round(diag.similarityScore * 100)}% similarity, ${diag.method} ${diag.url})`
    );
    for (const diff of diag.differences) {
      lines.push(`    - ${diff}`);
    }
  } else {
    lines.push("  Cassette contains 0 recorded HTTP interactions. Re-run with AGENTVCR_MODE=record locally.");
  }
  return lines.join("\n");
}

// src/security.ts
import { existsSync, lstatSync, mkdirSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, normalize, relative, resolve, sep } from "node:path";
var DEFAULT_SENSITIVE_HEADERS = /* @__PURE__ */ new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "x-goog-api-key",
  "anthropic-api-key",
  "openai-api-key",
  "cookie",
  "set-cookie",
  "x-auth-token",
  "x-access-token"
]);
var DEFAULT_SENSITIVE_QUERY_PARAMS = /* @__PURE__ */ new Set([
  "key",
  "api_key",
  "apikey",
  "token",
  "access_token",
  "auth",
  "signature",
  "sig",
  "x-amz-signature",
  "client_secret"
]);
var UNAMBIGUOUS_JSON_SECRET_KEYS = /* @__PURE__ */ new Set([
  ...DEFAULT_SENSITIVE_HEADERS,
  "api_key",
  "apikey",
  "access_token",
  "x-amz-signature",
  "client_secret"
]);
var PEM_KEY_TYPES = ["RSA ", "EC ", "OPENSSH ", "DSA ", "ENCRYPTED ", ""];
function replaceOrFindPemBlocks(text, onMatch) {
  let cursor = 0;
  let out = "";
  const beginPrefix = "-----BEGIN ";
  const privateSuffix = "PRIVATE KEY-----";
  while (cursor < text.length) {
    const bIdx = text.indexOf(beginPrefix, cursor);
    if (bIdx === -1) {
      out += text.slice(cursor);
      break;
    }
    out += text.slice(cursor, bIdx);
    let matchedType = null;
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
      out += text.slice(bIdx);
      break;
    }
    if (nextBegin !== -1 && nextBegin < fIdx) {
      out += text.slice(bIdx, nextBegin);
      cursor = nextBegin;
      continue;
    }
    const endPos = fIdx + footer.length;
    const hit = text.slice(bIdx, endPos);
    onMatch?.(hit);
    out += "<REDACTED:PEM_PRIVATE_KEY>";
    cursor = endPos;
  }
  return out;
}
var REGEX_SECRET_RULES = [
  {
    name: "ANTHROPIC_API_KEY",
    placeholder: "<REDACTED:ANTHROPIC_KEY>",
    regex: /\bsk-ant-api03-[A-Za-z0-9_-]{16,}\b/g
  },
  {
    name: "OPENAI_API_KEY",
    placeholder: "<REDACTED:OPENAI_KEY>",
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: "GOOGLE_API_KEY",
    placeholder: "<REDACTED:GOOGLE_KEY>",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g
  },
  {
    name: "GITHUB_TOKEN",
    placeholder: "<REDACTED:GITHUB_TOKEN>",
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b/g
  },
  {
    name: "AWS_ACCESS_KEY",
    placeholder: "<REDACTED:AWS_KEY>",
    regex: /\bAKIA[0-9A-Z]{16}\b/g
  },
  {
    name: "STRIPE_KEY",
    placeholder: "<REDACTED:STRIPE_KEY>",
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{16,}\b/g
  },
  {
    name: "SLACK_TOKEN",
    placeholder: "<REDACTED:SLACK_TOKEN>",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g
  },
  {
    name: "BEARER_TOKEN",
    placeholder: "Bearer <REDACTED:BEARER_TOKEN>",
    regex: /\bBearer\s+(?!<REDACTED)[A-Za-z0-9._~+/=-]{16,}\b/gi
  }
];
function isOutsideRelative(rel) {
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}
function pathOrSymlinkExists(p) {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}
function sanitizeRecordingSlug(rawName) {
  if (!rawName || typeof rawName !== "string") {
    throw new Error("Cassette recording name must be a non-empty string");
  }
  if (rawName.includes("\0")) {
    throw new Error("SecurityError: Null byte detected in cassette recording name");
  }
  const normalizedSlashes = rawName.replace(/\\/g, "/");
  const rawSegments = normalizedSlashes.split("/").filter((s) => s.length > 0);
  if (rawSegments.some((seg) => seg === ".." || seg === ".") || /^[A-Za-z]:/.test(normalizedSlashes) || normalizedSlashes.startsWith("//")) {
    throw new Error(
      `SecurityError (CVE-2026-19897 guard): Path traversal or unsafe root rejected in "${rawName}"`
    );
  }
  const safeSegments = rawSegments.map(
    (seg) => seg.trim().replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 120)
  ).filter((seg) => seg.length > 0 && seg !== "." && seg !== "..");
  if (safeSegments.length === 0) {
    return "recording";
  }
  return safeSegments.join("/");
}
function resolveSafeCassettePath(targetPath, rootDir) {
  if (!targetPath || targetPath.includes("\0")) {
    throw new Error("SecurityError: Invalid cassette file path");
  }
  if (!rootDir) {
    return resolve(targetPath);
  }
  const resolvedRoot = resolve(rootDir);
  mkdirSync(resolvedRoot, { recursive: true });
  const realRoot = realpathSync(resolvedRoot);
  const candidate = isAbsolute(targetPath) ? resolve(targetPath) : resolve(realRoot, normalize(targetPath));
  const relCandidate = relative(realRoot, candidate);
  if (relCandidate === "" || isOutsideRelative(relCandidate)) {
    throw new Error(
      `SecurityError (CVE-2026-19897 guard): Cassette path "${targetPath}" escapes root "${realRoot}"`
    );
  }
  let probe = candidate;
  while (!pathOrSymlinkExists(probe) && probe !== dirname(probe)) {
    probe = dirname(probe);
  }
  if (pathOrSymlinkExists(probe)) {
    let realTarget;
    try {
      realTarget = realpathSync(probe);
    } catch {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Dangling symlink escape detected under "${targetPath}"`
      );
    }
    const relReal = relative(realRoot, realTarget);
    if (isOutsideRelative(relReal)) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Symlink escape detected under "${targetPath}"`
      );
    }
  } else if (existsSync(dirname(candidate))) {
    const realDir = realpathSync(dirname(candidate));
    if (isOutsideRelative(relative(realRoot, realDir))) {
      throw new Error(
        `SecurityError (CVE-2026-19897 guard): Symlink escape detected under "${targetPath}"`
      );
    }
  }
  return candidate;
}
function snapSafeSplitIndex(str, cursor, rawEnd) {
  let end = Math.max(cursor + 1, Math.min(str.length, rawEnd));
  if (end >= str.length) return str.length;
  const windowStart = Math.max(cursor + 1, end - 32);
  const windowEnd = Math.min(str.length, end + 32);
  const slice = str.slice(windowStart, windowEnd);
  const doubleNl = slice.indexOf("\n\n");
  if (doubleNl !== -1) {
    end = windowStart + doubleNl + 2;
  } else {
    const singleNl = slice.indexOf("\n");
    if (singleNl !== -1) {
      end = windowStart + singleNl + 1;
    }
  }
  if (end < str.length) {
    const prevCode = str.charCodeAt(end - 1);
    const nextCode = str.charCodeAt(end);
    if (prevCode >= 55296 && prevCode <= 56319 && nextCode >= 56320 && nextCode <= 57343) {
      end++;
    }
  }
  return end;
}
var CassetteScrubber = class {
  enabled;
  sensitiveHeaders;
  sensitiveQueryParams;
  jsonSecretKeys;
  customPatterns;
  constructor(options = {}) {
    this.enabled = options.enabled ?? true;
    const extraHeaders = (options.redactHeaders ?? []).map((h) => h.toLowerCase());
    const extraQuery = (options.redactQueryParams ?? []).map((q) => q.toLowerCase());
    this.sensitiveHeaders = /* @__PURE__ */ new Set([...DEFAULT_SENSITIVE_HEADERS, ...extraHeaders]);
    this.sensitiveQueryParams = /* @__PURE__ */ new Set([...DEFAULT_SENSITIVE_QUERY_PARAMS, ...extraQuery]);
    this.jsonSecretKeys = /* @__PURE__ */ new Set([...UNAMBIGUOUS_JSON_SECRET_KEYS, ...extraHeaders, ...extraQuery]);
    this.customPatterns = (options.customSecretPatterns ?? []).map((p) => ({
      name: p.name,
      placeholder: `<REDACTED:${p.name}>`,
      regex: p.regex
    }));
  }
  scrubUrl(rawUrl) {
    if (!this.enabled || !rawUrl) return rawUrl;
    try {
      const parsed = new URL(rawUrl);
      let mutated = false;
      for (const key of [...parsed.searchParams.keys()]) {
        if (this.sensitiveQueryParams.has(key.toLowerCase())) {
          parsed.searchParams.set(key, "<REDACTED>");
          mutated = true;
        }
      }
      return this.scrubText(mutated ? parsed.toString() : rawUrl);
    } catch {
      return this.scrubText(rawUrl);
    }
  }
  scrubHeaders(headers) {
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      const scrubbedVal = this.enabled && this.sensitiveHeaders.has(lower) ? "<REDACTED>" : this.enabled ? this.scrubText(v) : v;
      Object.defineProperty(out, lower, {
        value: scrubbedVal,
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return out;
  }
  scrubText(text) {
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
  scrubStreamChunks(chunks) {
    if (!this.enabled || chunks.length === 0) return chunks;
    const out = [];
    let idx = 0;
    while (idx < chunks.length) {
      if (chunks[idx].encoding === "base64") {
        out.push(chunks[idx]);
        idx++;
        continue;
      }
      const runStart = idx;
      while (idx < chunks.length && chunks[idx].encoding === "utf8") {
        idx++;
      }
      const run = chunks.slice(runStart, idx);
      const fullOriginal = run.map((c) => c.data).join("");
      const fullScrubbed = this.scrubText(fullOriginal);
      if (fullScrubbed === fullOriginal) {
        out.push(...run);
        continue;
      }
      const totalOrigLen = Math.max(1, fullOriginal.length);
      const totalNewLen = fullScrubbed.length;
      let cursor = 0;
      for (let i = 0; i < run.length; i++) {
        const frame = run[i];
        if (i === run.length - 1 || cursor >= totalNewLen) {
          out.push({
            offsetMs: frame.offsetMs,
            encoding: "utf8",
            data: fullScrubbed.slice(cursor)
          });
          cursor = totalNewLen;
        } else {
          const targetLen = Math.max(1, Math.round(frame.data.length / totalOrigLen * totalNewLen));
          const end = snapSafeSplitIndex(fullScrubbed, cursor, cursor + targetLen);
          out.push({
            offsetMs: frame.offsetMs,
            encoding: "utf8",
            data: fullScrubbed.slice(cursor, end)
          });
          cursor = end;
        }
      }
    }
    return out;
  }
  scrubJsonValue(val, seen = /* @__PURE__ */ new WeakSet()) {
    if (!this.enabled || val === null || val === void 0) return val;
    if (typeof val === "string") {
      return this.scrubText(val);
    }
    if (typeof val !== "object") {
      return val;
    }
    if (seen.has(val)) {
      return "[Circular]";
    }
    seen.add(val);
    if (Array.isArray(val)) {
      return val.map((item) => this.scrubJsonValue(item, seen));
    }
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      let nextVal;
      if (typeof v === "string" && this.jsonSecretKeys.has(k.toLowerCase())) {
        nextVal = "<REDACTED>";
      } else {
        nextVal = this.scrubJsonValue(v, seen);
      }
      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return out;
  }
};
function auditCassetteForSecrets(cassette, cassettePath, customSecretPatterns) {
  const findings = [];
  const rules = [
    ...REGEX_SECRET_RULES.map((r) => ({ name: r.name, regex: r.regex })),
    ...customSecretPatterns ?? []
  ];
  const scanString = (text, location) => {
    if (!text) return;
    replaceOrFindPemBlocks(text, (hit) => {
      if (!hit.includes("<REDACTED")) {
        findings.push({
          cassettePath,
          location,
          ruleName: "PEM_PRIVATE_KEY",
          preview: `${hit.slice(0, 15)}...`
        });
      }
    });
    for (const rule of rules) {
      const baseFlags = rule.regex.flags.includes("g") ? rule.regex.flags : `${rule.regex.flags}g`;
      const rx = new RegExp(rule.regex.source, baseFlags);
      let m;
      while ((m = rx.exec(text)) !== null) {
        const hit = m[0];
        if (!hit) {
          rx.lastIndex++;
          continue;
        }
        if (hit.includes("<REDACTED")) continue;
        findings.push({
          cassettePath,
          location,
          ruleName: rule.name,
          preview: `${hit.slice(0, 7)}...${hit.slice(-3)}`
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
      const joined = entry.response.chunks.filter((c) => c.encoding === "utf8").map((c) => c.data).join("");
      scanString(joined, `httpInteractions[${idx}].response.chunks`);
    }
    if (entry.response.reconstructed) {
      scanString(
        JSON.stringify(entry.response.reconstructed),
        `httpInteractions[${idx}].response.reconstructed`
      );
    }
  });
  cassette.mcpExchanges.forEach((ex, idx) => {
    scanString(JSON.stringify(ex.request), `mcpExchanges[${idx}].request`);
    if (ex.canonicalParams !== void 0) {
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

// src/sse-stream.ts
function isStreamingContentType(contentType) {
  if (!contentType) return false;
  const lower = contentType.toLowerCase();
  return lower.includes("text/event-stream") || lower.includes("application/x-ndjson") || lower.includes("application/ndjson") || lower.includes("application/jsonl");
}
function parseSseEventsFromText(fullText) {
  const normalized = fullText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const blocks = normalized.split("\n\n");
  const events = [];
  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = "message";
    let id;
    const dataLines = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const colon = line.indexOf(":");
      const field = colon >= 0 ? line.slice(0, colon) : line;
      let val = colon >= 0 ? line.slice(colon + 1) : "";
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") eventName = val;
      else if (field === "data") dataLines.push(val);
      else if (field === "id") id = val;
    }
    if (dataLines.length > 0) {
      events.push({
        event: eventName,
        data: dataLines.join("\n"),
        ...id !== void 0 ? { id } : {}
      });
    }
  }
  return events;
}
function reconstructStreamSummary(chunks, contentType, dialect, fallbackModel) {
  const fullText = chunks.map((c) => c.encoding === "base64" ? Buffer.from(c.data, "base64").toString("utf8") : c.data).join("");
  const ttftMs = chunks.length > 0 ? Math.round(chunks[0].offsetMs * 100) / 100 : 0;
  const totalStreamMs = chunks.length > 0 ? Math.round(chunks.reduce((acc, c) => acc + c.offsetMs, 0) * 100) / 100 : 0;
  const isSse = contentType.toLowerCase().includes("text/event-stream") || /(?:^|\r?\n)(?:event|data):\s/.test(fullText);
  const protocol = isSse ? "sse" : contentType.toLowerCase().includes("ndjson") || contentType.toLowerCase().includes("jsonl") ? "ndjson" : "raw-chunks";
  let provider = null;
  let model = fallbackModel;
  let assembledText = "";
  let reasoningText = "";
  const usage = {};
  const toolAccum = /* @__PURE__ */ new Map();
  const jsonPayloads = [];
  if (isSse) {
    const events = parseSseEventsFromText(fullText);
    for (const ev of events) {
      if (ev.data.trim() === "[DONE]") continue;
      try {
        const obj = JSON.parse(ev.data);
        jsonPayloads.push({ eventName: ev.event, obj });
      } catch {
      }
    }
  } else {
    for (const line of fullText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed);
        jsonPayloads.push({ eventName: "ndjson", obj });
      } catch {
      }
    }
  }
  for (const { obj } of jsonPayloads) {
    if (typeof obj.model === "string" && !model) {
      model = obj.model;
    }
    if (Array.isArray(obj.choices)) {
      provider = provider ?? "openai";
      for (const ch of obj.choices) {
        const delta = ch.delta ?? ch.message;
        if (!delta) continue;
        if (typeof delta.content === "string") {
          assembledText += delta.content;
        }
        if (typeof delta.reasoning_content === "string") {
          reasoningText += delta.reasoning_content;
        }
        if (Array.isArray(delta.tool_calls)) {
          for (const tc of delta.tool_calls) {
            const key = `oai_${String(tc.index ?? 0)}`;
            const cur = toolAccum.get(key) ?? { name: "", args: "" };
            if (typeof tc.id === "string") cur.id = tc.id;
            const fn = tc.function;
            if (fn) {
              if (typeof fn.name === "string") cur.name += fn.name;
              if (typeof fn.arguments === "string") cur.args += fn.arguments;
            }
            toolAccum.set(key, cur);
          }
        }
      }
    }
    if (typeof obj.type === "string" && obj.type.startsWith("response.")) {
      provider = provider ?? "openai";
      if (obj.type === "response.output_text.delta" && typeof obj.delta === "string") {
        assembledText += obj.delta;
      }
      if (obj.type === "response.function_call_arguments.delta" && typeof obj.delta === "string") {
        const key = `resp_${String(obj.item_id ?? obj.output_index ?? 0)}`;
        const cur = toolAccum.get(key) ?? { name: String(obj.name ?? "function"), args: "" };
        cur.args += obj.delta;
        toolAccum.set(key, cur);
      }
      if (obj.response && typeof obj.response === "object") {
        const rObj = obj.response;
        if (typeof rObj.model === "string") model = rObj.model;
        if (rObj.usage && typeof rObj.usage === "object") {
          const u = rObj.usage;
          if (typeof u.input_tokens === "number") usage.inputTokens = u.input_tokens;
          if (typeof u.output_tokens === "number") usage.outputTokens = u.output_tokens;
        }
      }
    }
    if (obj.type === "message_start" || obj.type === "content_block_start" || obj.type === "content_block_delta" || obj.type === "message_delta") {
      provider = "anthropic";
      if (obj.type === "message_start" && obj.message && typeof obj.message === "object") {
        const msg = obj.message;
        if (typeof msg.model === "string") model = msg.model;
        const u = msg.usage;
        if (u) {
          if (typeof u.input_tokens === "number") {
            usage.inputTokens = u.input_tokens + (u.cache_read_input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0);
          }
          if (typeof u.cache_read_input_tokens === "number") {
            usage.cachedInputTokens = u.cache_read_input_tokens;
          }
          if (typeof u.output_tokens === "number") usage.outputTokens = u.output_tokens;
        }
      }
      if (obj.type === "content_block_start" && obj.content_block && typeof obj.content_block === "object") {
        const cb = obj.content_block;
        if (cb.type === "tool_use") {
          const key = `anth_${String(obj.index ?? 0)}`;
          toolAccum.set(key, {
            id: typeof cb.id === "string" ? cb.id : void 0,
            name: String(cb.name ?? ""),
            args: ""
          });
        }
      }
      if (obj.type === "content_block_delta" && obj.delta && typeof obj.delta === "object") {
        const d = obj.delta;
        if (d.type === "text_delta" && typeof d.text === "string") {
          assembledText += d.text;
        } else if (d.type === "thinking_delta" && typeof d.thinking === "string") {
          reasoningText += d.thinking;
        } else if (d.type === "input_json_delta" && typeof d.partial_json === "string") {
          const key = `anth_${String(obj.index ?? 0)}`;
          const cur = toolAccum.get(key) ?? { name: "tool_use", args: "" };
          cur.args += d.partial_json;
          toolAccum.set(key, cur);
        }
      }
      if (obj.type === "message_delta" && obj.usage && typeof obj.usage === "object") {
        const u = obj.usage;
        if (typeof u.output_tokens === "number") usage.outputTokens = u.output_tokens;
      }
    }
    if (Array.isArray(obj.candidates)) {
      provider = "google";
      for (const cand of obj.candidates) {
        const content = cand.content;
        if (content && Array.isArray(content.parts)) {
          for (const part of content.parts) {
            if (typeof part.text === "string") assembledText += part.text;
            if (part.functionCall && typeof part.functionCall === "object") {
              const fc = part.functionCall;
              const key = `gem_${toolAccum.size}`;
              toolAccum.set(key, {
                name: String(fc.name ?? "function"),
                args: JSON.stringify(fc.args ?? {})
              });
            }
          }
        }
      }
      if (obj.usageMetadata && typeof obj.usageMetadata === "object") {
        const u = obj.usageMetadata;
        if (typeof u.promptTokenCount === "number") usage.inputTokens = u.promptTokenCount;
        if (typeof u.candidatesTokenCount === "number") usage.outputTokens = u.candidatesTokenCount;
        if (typeof u.cachedContentTokenCount === "number") {
          usage.cachedInputTokens = u.cachedContentTokenCount;
        }
      }
    }
    if (obj.usage && typeof obj.usage === "object" && provider === "openai") {
      const u = obj.usage;
      if (typeof u.prompt_tokens === "number") usage.inputTokens = u.prompt_tokens;
      if (typeof u.completion_tokens === "number") usage.outputTokens = u.completion_tokens;
      const pDet = u.prompt_tokens_details;
      if (typeof pDet?.cached_tokens === "number") usage.cachedInputTokens = pDet.cached_tokens;
      const cDet = u.completion_tokens_details;
      if (typeof cDet?.reasoning_tokens === "number") usage.reasoningTokens = cDet.reasoning_tokens;
    }
  }
  if (!provider && dialect !== "generic-http") {
    provider = dialect.split("-")[0] ?? null;
  }
  return {
    protocol,
    provider,
    model,
    eventCount: jsonPayloads.length || chunks.length,
    ttftMs,
    totalStreamMs,
    assembledText,
    ...reasoningText ? { reasoningText } : {},
    toolCalls: [...toolAccum.values()].map((t) => ({
      ...t.id ? { id: t.id } : {},
      name: t.name,
      argumentsJson: t.args || "{}"
    })),
    ...Object.keys(usage).length > 0 ? { usage } : {}
  };
}
function teeAndCaptureWebStream(liveStream, startedAtPerfMs, onComplete, options) {
  const isBinary = options?.binary ?? false;
  const reader = liveStream.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const frames = [];
  let lastTick = startedAtPerfMs;
  let finalized = false;
  const finalize = () => {
    if (finalized) return;
    finalized = true;
    if (!isBinary) {
      const tail = decoder.decode();
      if (tail.length > 0) {
        frames.push({ offsetMs: 0, encoding: "utf8", data: tail });
      }
    }
    onComplete(frames);
  };
  return new ReadableStream({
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
              encoding: "base64",
              data: Buffer.from(value).toString("base64")
            });
          }
        } else {
          const decodedText = decoder.decode(value, { stream: true });
          if (decodedText.length > 0) {
            frames.push({
              offsetMs,
              encoding: "utf8",
              data: decodedText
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
    }
  });
}
function computeReplayDelayMs(offsetMs, pacing) {
  if (pacing === "instant") return 0;
  if (pacing === "realtime") return Math.max(0, offsetMs);
  const speedup = Math.max(0.1, pacing.speedup);
  return Math.max(0, offsetMs / speedup);
}
function createReplayedWebStream(chunks, pacing = "instant", signal) {
  let idx = 0;
  return new ReadableStream({
    async pull(controller) {
      if (signal?.aborted) {
        controller.error(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
        return;
      }
      if (idx >= chunks.length) {
        controller.close();
        return;
      }
      const frame = chunks[idx++];
      const delayMs = computeReplayDelayMs(frame.offsetMs, pacing);
      if (delayMs > 0) {
        await new Promise((resolveDelay, rejectDelay) => {
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolveDelay();
          }, delayMs);
          const onAbort = () => {
            clearTimeout(timer);
            rejectDelay(
              signal?.reason ?? new DOMException("The operation was aborted.", "AbortError")
            );
          };
          signal?.addEventListener("abort", onAbort, { once: true });
        });
      } else {
        await Promise.resolve();
      }
      if (signal?.aborted) {
        controller.error(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
        return;
      }
      const bytes = frame.encoding === "base64" ? new Uint8Array(Buffer.from(frame.data, "base64")) : new TextEncoder().encode(frame.data);
      controller.enqueue(bytes);
    }
  });
}

// src/http-interceptor.ts
var NULL_BODY_STATUSES = /* @__PURE__ */ new Set([101, 204, 205, 304]);
function isBinaryContentType(contentType) {
  const lower = contentType.toLowerCase();
  return lower.includes("octet-stream") || lower.includes("image/") || lower.includes("audio/") || lower.includes("video/") || lower.includes("protobuf") || lower.includes("application/pdf") || lower.includes("application/zip");
}
function createEmptyCassette(name) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  return {
    schemaVersion: "agentvcr/v1",
    name,
    createdAt: now,
    updatedAt: now,
    httpInteractions: [],
    mcpExchanges: []
  };
}
function loadCassetteFile(filePath) {
  const raw = readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw);
  if (parsed.schemaVersion !== "agentvcr/v1") {
    throw new Error(`Unsupported AgentVCR cassette schemaVersion in ${filePath}`);
  }
  parsed.httpInteractions = parsed.httpInteractions ?? [];
  parsed.mcpExchanges = parsed.mcpExchanges ?? [];
  return parsed;
}
function saveCassetteFile(filePath, cassette, options) {
  mkdirSync2(dirname2(filePath), { recursive: true });
  if (options?.touchUpdatedAt || !cassette.updatedAt) {
    cassette.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  }
  writeFileSync(filePath, JSON.stringify(cassette, null, 2) + "\n", "utf8");
}
function headersToRecord(headers) {
  const out = {};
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
    if (v === void 0 || v === null) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  return out;
}
async function extractFetchInput(input, init, originalFetch) {
  void originalFetch;
  if (typeof Request !== "undefined" && input instanceof Request) {
    const cloned = input.clone();
    const url2 = cloned.url;
    const method2 = (init?.method ?? cloned.method ?? "GET").toUpperCase();
    const mergedHeaders = {
      ...headersToRecord(cloned.headers),
      ...headersToRecord(init?.headers)
    };
    let bodyBytes2 = null;
    if (init?.body !== void 0 && init.body !== null) {
      bodyBytes2 = await bodyInitToBytes(init.body);
    } else if (method2 !== "GET" && method2 !== "HEAD") {
      const ab = await cloned.arrayBuffer();
      if (ab.byteLength > 0) bodyBytes2 = new Uint8Array(ab);
    }
    const bodyText2 = bodyBytes2 ? Buffer.from(bodyBytes2).toString("utf8") : "";
    return {
      method: method2,
      url: url2,
      headers: mergedHeaders,
      bodyText: bodyText2,
      bodyBytes: bodyBytes2,
      signal: init?.signal ?? cloned.signal ?? null
    };
  }
  const url = typeof input === "string" ? input : input.toString();
  const method = (init?.method ?? "GET").toUpperCase();
  const headers = headersToRecord(init?.headers);
  const bodyBytes = init?.body !== void 0 && init.body !== null ? await bodyInitToBytes(init.body) : null;
  const bodyText = bodyBytes ? Buffer.from(bodyBytes).toString("utf8") : "";
  return {
    method,
    url,
    headers,
    bodyText,
    bodyBytes,
    signal: init?.signal ?? null
  };
}
async function bodyInitToBytes(body) {
  if (typeof body === "string") return new TextEncoder().encode(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    return new TextEncoder().encode(body.toString());
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return new Uint8Array(await body.arrayBuffer());
  }
  const resp = new Response(body);
  return new Uint8Array(await resp.arrayBuffer());
}
var AgentVcrSession = class {
  cassettePath;
  mode;
  replayPacing;
  scrubber;
  options;
  cassette;
  consumedIndices = /* @__PURE__ */ new Set();
  pendingStreams = /* @__PURE__ */ new Set();
  nextHttpSeq = 1;
  dirty = false;
  active = false;
  savedFetch = null;
  savedHttpRequest = null;
  savedHttpGet = null;
  savedHttpsRequest = null;
  savedHttpsGet = null;
  constructor(options) {
    this.cassettePath = resolveSafeCassettePath(
      options.cassettePath,
      options.cassettesRootDir
    );
    const envMode = process.env.AGENTVCR_MODE;
    const defaultMode = envMode ?? (process.env.CI === "true" || process.env.CI === "1" ? "replay" : "auto");
    this.mode = options.mode ?? defaultMode;
    this.replayPacing = options.replayPacing ?? "instant";
    this.scrubber = new CassetteScrubber(options.scrubber);
    this.options = options;
    if (this.mode === "record" || !existsSync2(this.cassettePath)) {
      this.cassette = createEmptyCassette(
        basename(this.cassettePath).replace(/\.agentvcr\.json$|\.json$/i, "")
      );
      if (this.mode === "record") {
        this.dirty = true;
      }
    } else {
      this.cassette = loadCassetteFile(this.cassettePath);
    }
    this.nextHttpSeq = this.cassette.httpInteractions.length + 1;
  }
  get stats() {
    const total = this.cassette.httpInteractions.length;
    const replayed = this.consumedIndices.size;
    return {
      totalRecorded: total,
      replayedCount: replayed,
      unusedCount: Math.max(0, total - replayed)
    };
  }
  start() {
    if (this.active) return this;
    this.active = true;
    if (this.options.interceptFetch ?? true) {
      this.savedFetch = globalThis.fetch;
      const origFetch = this.savedFetch;
      globalThis.fetch = ((input, init) => this.handleFetch(input, init, origFetch));
    }
    if (this.options.interceptNodeHttp ?? true) {
      this.installNodeHttpHooks();
    }
    return this;
  }
  async stop() {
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
    if (this.options.strictUnusedEntries && (this.mode === "replay" || this.mode === "auto" && !this.dirty)) {
      const unused = this.cassette.httpInteractions.filter(
        (_, idx) => !this.consumedIndices.has(idx)
      );
      if (unused.length > 0) {
        throw new Error(
          `[AgentVCR] strictUnusedEntries violation: ${unused.length} cassette interaction(s) were never replayed (${unused.map((u) => u.id).join(", ")})`
        );
      }
    }
  }
  shouldPassthroughHost(urlStr) {
    if (this.mode === "passthrough") return true;
    const list = this.options.passthroughHosts;
    if (!list || list.length === 0) return false;
    try {
      const u = new URL(urlStr);
      return list.some(
        (h) => u.hostname.toLowerCase() === h.toLowerCase() || u.host.toLowerCase() === h.toLowerCase()
      );
    } catch {
      return false;
    }
  }
  recomputedHashes = /* @__PURE__ */ new WeakMap();
  entryMatchesHash(entry, hash) {
    if (entry.fingerprint.hash === hash) return true;
    if (!this.options.canonicalizer) return false;
    let recomputed = this.recomputedHashes.get(entry);
    if (!recomputed) {
      recomputed = computeRequestFingerprint(
        {
          method: entry.request.method,
          url: entry.request.url,
          headers: entry.request.headers,
          bodyText: entry.request.bodyText
        },
        this.options.canonicalizer
      ).hash;
      this.recomputedHashes.set(entry, recomputed);
    }
    return recomputed === hash;
  }
  findMatchingInteraction(hash) {
    for (let i = 0; i < this.cassette.httpInteractions.length; i++) {
      const entry = this.cassette.httpInteractions[i];
      if (!this.consumedIndices.has(i) && this.entryMatchesHash(entry, hash)) {
        this.consumedIndices.add(i);
        return entry;
      }
    }
    if (this.options.allowSequentialDuplicates ?? true) {
      for (let i = 0; i < this.cassette.httpInteractions.length; i++) {
        const entry = this.cassette.httpInteractions[i];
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
  async executeHttp(reqInfo, realFetch) {
    if (this.shouldPassthroughHost(reqInfo.url)) {
      return realFetch(reqInfo.url, {
        method: reqInfo.method,
        headers: reqInfo.headers,
        body: reqInfo.bodyBytes ? Buffer.from(reqInfo.bodyBytes) : void 0,
        signal: reqInfo.signal
      });
    }
    const fp = computeRequestFingerprint(
      {
        method: reqInfo.method,
        url: reqInfo.url,
        headers: reqInfo.headers,
        bodyText: reqInfo.bodyText
      },
      this.options.canonicalizer
    );
    const canReplay = this.mode === "replay" || this.mode === "update-missing" || this.mode === "auto" && existsSync2(this.cassettePath);
    if (canReplay) {
      const hit = this.findMatchingInteraction(fp.hash);
      if (hit) {
        return this.buildReplayedResponse(hit, reqInfo.signal);
      }
      if (this.mode === "replay" || this.mode === "auto" && existsSync2(this.cassettePath)) {
        throw new Error(
          formatDriftErrorMessage(fp, this.cassettePath, this.cassette.httpInteractions)
        );
      }
    }
    const startedAt = performance.now();
    const liveResp = await realFetch(reqInfo.url, {
      method: reqInfo.method,
      headers: reqInfo.headers,
      body: reqInfo.bodyBytes ? Buffer.from(reqInfo.bodyBytes) : void 0,
      signal: reqInfo.signal
    });
    const headersLatencyMs = Math.round((performance.now() - startedAt) * 100) / 100;
    const respHeaders = {};
    liveResp.headers.forEach((v, k) => {
      const lk = k.toLowerCase();
      if (lk !== "content-encoding" && lk !== "transfer-encoding" && lk !== "content-length") {
        respHeaders[lk] = v;
      }
    });
    const contentType = respHeaders["content-type"] ?? "";
    const isStream = Boolean(liveResp.body) && (isStreamingContentType(contentType) || fp.isStreamingRequest);
    const scrubbedReq = {
      method: reqInfo.method,
      url: this.scrubber.scrubUrl(reqInfo.url),
      headers: this.scrubber.scrubHeaders(reqInfo.headers),
      bodyText: this.scrubber.scrubText(reqInfo.bodyText)
    };
    const scrubbedRespHeaders = this.scrubber.scrubHeaders(respHeaders);
    const scrubbedFp = {
      ...fp,
      canonicalUrl: this.scrubber.scrubUrl(fp.canonicalUrl),
      canonicalBody: this.scrubber.scrubJsonValue(fp.canonicalBody),
      canonicalBodyText: this.scrubber.scrubText(fp.canonicalBodyText)
    };
    const entryId = `http_${String(this.nextHttpSeq++).padStart(3, "0")}`;
    if (isStream && liveResp.body) {
      let resolveDone;
      const donePromise = new Promise((r) => {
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
              fp.model
            );
            const entry2 = {
              id: entryId,
              kind: "http-stream",
              recordedAt: (/* @__PURE__ */ new Date()).toISOString(),
              fingerprint: scrubbedFp,
              request: scrubbedReq,
              response: {
                status: liveResp.status,
                statusText: liveResp.statusText,
                headers: scrubbedRespHeaders,
                latencyMs: headersLatencyMs,
                chunks: scrubbedChunks,
                reconstructed
              }
            };
            this.cassette.httpInteractions.push(entry2);
            this.dirty = true;
          } finally {
            this.pendingStreams.delete(donePromise);
            resolveDone();
          }
        },
        { binary: streamIsBinary }
      );
      return new Response(NULL_BODY_STATUSES.has(liveResp.status) ? null : teedBody, {
        status: liveResp.status,
        statusText: liveResp.statusText,
        headers: respHeaders
      });
    }
    const rawBuf = Buffer.from(await liveResp.arrayBuffer());
    const isBinary = isBinaryContentType(contentType);
    const bodyEncoding = isBinary ? "base64" : "utf8";
    const bodyText = isBinary ? rawBuf.toString("base64") : this.scrubber.scrubText(rawBuf.toString("utf8"));
    const entry = {
      id: entryId,
      kind: "http-unary",
      recordedAt: (/* @__PURE__ */ new Date()).toISOString(),
      fingerprint: scrubbedFp,
      request: scrubbedReq,
      response: {
        status: liveResp.status,
        statusText: liveResp.statusText,
        headers: scrubbedRespHeaders,
        latencyMs: headersLatencyMs,
        bodyEncoding,
        bodyText
      }
    };
    this.cassette.httpInteractions.push(entry);
    this.dirty = true;
    return new Response(NULL_BODY_STATUSES.has(liveResp.status) ? null : rawBuf, {
      status: liveResp.status,
      statusText: liveResp.statusText,
      headers: respHeaders
    });
  }
  async handleFetch(input, init, origFetch) {
    const reqInfo = await extractFetchInput(input, init, origFetch);
    return this.executeHttp(reqInfo, origFetch);
  }
  buildReplayedResponse(hit, signal) {
    if (signal?.aborted) {
      throw signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
    }
    if (NULL_BODY_STATUSES.has(hit.response.status)) {
      return new Response(null, {
        status: hit.response.status,
        statusText: hit.response.statusText,
        headers: hit.response.headers
      });
    }
    if (hit.kind === "http-stream" && hit.response.chunks) {
      const stream = createReplayedWebStream(
        hit.response.chunks,
        this.replayPacing,
        signal
      );
      return new Response(stream, {
        status: hit.response.status,
        statusText: hit.response.statusText,
        headers: hit.response.headers
      });
    }
    const rawBytes = hit.response.bodyEncoding === "base64" ? Buffer.from(hit.response.bodyText ?? "", "base64") : Buffer.from(hit.response.bodyText ?? "", "utf8");
    return new Response(rawBytes, {
      status: hit.response.status,
      statusText: hit.response.statusText,
      headers: hit.response.headers
    });
  }
  /**
   * Hooks `http.request`, `http.get`, `https.request`, and `https.get` so libraries
   * built on Node's `ClientRequest` (`axios`, `got`, `superagent`, custom clients)
   * record and replay seamlessly alongside `fetch`!
   */
  installNodeHttpHooks() {
    const realFetch = this.savedFetch ?? globalThis.fetch;
    this.savedHttpRequest = http.request;
    this.savedHttpGet = http.get;
    this.savedHttpsRequest = https.request;
    this.savedHttpsGet = https.get;
    const makeInterceptor = (defaultProtocol, origReqFn) => {
      return (urlOrOpts, optsOrCb, maybeCb) => {
        let targetUrl;
        let options = {};
        let callback;
        if (typeof urlOrOpts === "string" || urlOrOpts instanceof URL) {
          targetUrl = typeof urlOrOpts === "string" ? new URL(urlOrOpts) : urlOrOpts;
          if (typeof optsOrCb === "function") {
            callback = optsOrCb;
          } else if (optsOrCb) {
            options = optsOrCb;
            callback = maybeCb;
          }
        } else {
          options = urlOrOpts;
          callback = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
          const proto = options.protocol ?? defaultProtocol;
          const rawHost = String(options.hostname ?? options.host ?? "localhost");
          const isUnbracketedIpv6 = rawHost.includes(":") && !rawHost.startsWith("[") && (options.hostname !== void 0 || rawHost.indexOf(":") !== rawHost.lastIndexOf(":"));
          const formattedHost = isUnbracketedIpv6 ? `[${rawHost}]` : rawHost;
          const hasEmbeddedPort = !isUnbracketedIpv6 && (formattedHost.startsWith("[") ? /\]:\d+$/.test(formattedHost) : formattedHost.includes(":"));
          const portPart = options.port && !hasEmbeddedPort ? `:${options.port}` : "";
          const pathPart = options.path ?? "/";
          targetUrl = new URL(`${proto}//${formattedHost}${portPart}${pathPart}`);
        }
        if (this.shouldPassthroughHost(targetUrl.toString())) {
          return origReqFn(urlOrOpts, optsOrCb, maybeCb);
        }
        return this.createSyntheticClientRequest(targetUrl, options, realFetch, callback);
      };
    };
    const hookedHttpReq = makeInterceptor("http:", this.savedHttpRequest);
    const hookedHttpsReq = makeInterceptor("https:", this.savedHttpsRequest);
    http.request = hookedHttpReq;
    http.get = ((...args) => {
      const req = hookedHttpReq(...args);
      req.end();
      return req;
    });
    https.request = hookedHttpsReq;
    https.get = ((...args) => {
      const req = hookedHttpsReq(...args);
      req.end();
      return req;
    });
  }
  createSyntheticClientRequest(targetUrl, options, realFetch, callback) {
    const self = this;
    const reqEmitter = new EventEmitter();
    const reqChunks = [];
    const abortCtrl = new AbortController();
    const hdrs = headersToRecord(options.headers);
    const method = (options.method ?? "GET").toUpperCase();
    let ended = false;
    if (callback) {
      reqEmitter.once("response", callback);
    }
    Object.assign(reqEmitter, {
      _headers: hdrs,
      aborted: false,
      destroyed: false,
      setHeader(name, value) {
        hdrs[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : String(value);
        return reqEmitter;
      },
      getHeader(name) {
        return hdrs[name.toLowerCase()];
      },
      removeHeader(name) {
        delete hdrs[name.toLowerCase()];
      },
      flushHeaders() {
      },
      setNoDelay() {
        return reqEmitter;
      },
      setSocketKeepAlive() {
        return reqEmitter;
      },
      setTimeout(ms, cb) {
        if (cb) reqEmitter.once("timeout", cb);
        setTimeout(() => {
          if (!ended) reqEmitter.emit("timeout");
        }, ms).unref?.();
        return reqEmitter;
      },
      write(chunk, encodingOrCb, cb) {
        const enc = typeof encodingOrCb === "string" ? encodingOrCb : "utf8";
        const doneCb = typeof encodingOrCb === "function" ? encodingOrCb : cb;
        if (chunk) {
          reqChunks.push(
            typeof chunk === "string" ? Buffer.from(chunk, enc) : Buffer.from(chunk)
          );
        }
        doneCb?.(null);
        return true;
      },
      abort() {
        abortCtrl.abort();
        reqEmitter.emit("abort");
      },
      destroy(err) {
        abortCtrl.abort(err);
        if (err) reqEmitter.emit("error", err);
        return reqEmitter;
      },
      end(chunkOrCb, encodingOrCb, cb) {
        if (ended) return reqEmitter;
        ended = true;
        if (chunkOrCb && typeof chunkOrCb !== "function") {
          const enc = typeof encodingOrCb === "string" ? encodingOrCb : "utf8";
          reqChunks.push(
            typeof chunkOrCb === "string" ? Buffer.from(chunkOrCb, enc) : Buffer.from(chunkOrCb)
          );
        }
        const finalCb = typeof chunkOrCb === "function" ? chunkOrCb : typeof encodingOrCb === "function" ? encodingOrCb : cb;
        finalCb?.();
        const fullReqBuf = Buffer.concat(reqChunks);
        void (async () => {
          try {
            const resp = await self.executeHttp(
              {
                method,
                url: targetUrl.toString(),
                headers: hdrs,
                bodyText: fullReqBuf.toString("utf8"),
                bodyBytes: fullReqBuf.length > 0 ? new Uint8Array(fullReqBuf) : null,
                signal: abortCtrl.signal
              },
              realFetch
            );
            const incoming = new PassThrough();
            const respHdrs = {};
            const rawHeaders = [];
            resp.headers.forEach((v, k) => {
              respHdrs[k.toLowerCase()] = v;
              rawHeaders.push(k, v);
            });
            Object.assign(incoming, {
              statusCode: resp.status,
              statusMessage: resp.statusText,
              headers: respHdrs,
              rawHeaders,
              httpVersion: "1.1",
              complete: false
            });
            reqEmitter.emit("response", incoming);
            if (resp.body) {
              const reader = resp.body.getReader();
              while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                incoming.write(Buffer.from(value));
              }
            }
            Object.assign(incoming, { complete: true });
            incoming.end();
          } catch (err) {
            reqEmitter.emit("error", err instanceof Error ? err : new Error(String(err)));
          }
        })();
        return reqEmitter;
      }
    });
    return reqEmitter;
  }
};
var AgentVcrProxyServer = class {
  targetOrigin;
  session;
  host;
  requestedPort;
  realFetch;
  server = null;
  boundPort = 0;
  constructor(options) {
    this.targetOrigin = options.targetOrigin.replace(/\/+$/, "");
    this.host = options.host ?? "127.0.0.1";
    this.requestedPort = options.port ?? 0;
    this.realFetch = globalThis.fetch;
    this.session = new AgentVcrSession({
      cassettePath: options.cassettePath,
      ...options.cassettesRootDir ? { cassettesRootDir: options.cassettesRootDir } : {},
      mode: options.mode ?? "auto",
      replayPacing: options.replayPacing ?? "instant",
      interceptFetch: false,
      interceptNodeHttp: false,
      canonicalizer: {
        urlMatchScope: "pathname-and-query",
        ...options.canonicalizer
      },
      ...options.scrubber ? { scrubber: options.scrubber } : {}
    });
  }
  get port() {
    return this.boundPort;
  }
  get baseUrl() {
    return `http://${this.host}:${this.boundPort}`;
  }
  async start() {
    if (this.server) return { port: this.boundPort, baseUrl: this.baseUrl };
    this.session.start();
    const srv = createServer((req, res) => {
      void this.handleProxyRequest(req, res);
    });
    await new Promise((resolveListen, rejectListen) => {
      srv.once("error", rejectListen);
      srv.listen(this.requestedPort, this.host, () => {
        srv.removeListener("error", rejectListen);
        this.boundPort = srv.address().port;
        resolveListen();
      });
    });
    this.server = srv;
    return { port: this.boundPort, baseUrl: this.baseUrl };
  }
  async stop() {
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise((r) => srv.close(() => r()));
    }
    await this.session.stop();
  }
  async handleProxyRequest(req, res) {
    try {
      const chunks = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      }
      const bodyBuf = Buffer.concat(chunks);
      const upstreamUrl = `${this.targetOrigin}${req.url ?? "/"}`;
      const hdrs = headersToRecord(req.headers);
      for (const hop of [
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade"
      ]) {
        delete hdrs[hop];
      }
      const abortCtrl = new AbortController();
      res.on("close", () => {
        if (!res.writableEnded) {
          abortCtrl.abort();
        }
      });
      const vcrResp = await this.session.executeHttp(
        {
          method: (req.method ?? "GET").toUpperCase(),
          url: upstreamUrl,
          headers: hdrs,
          bodyText: bodyBuf.toString("utf8"),
          bodyBytes: bodyBuf.length > 0 ? new Uint8Array(bodyBuf) : null,
          signal: abortCtrl.signal
        },
        this.realFetch
      );
      const outHdrs = {};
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
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "AgentVCRProxyError", message: msg }));
    }
  }
};

// src/mcp-vcr.ts
import { spawn } from "node:child_process";
import { createHash as createHash2 } from "node:crypto";
import { existsSync as existsSync3 } from "node:fs";
import { basename as basename2 } from "node:path";
import { createInterface } from "node:readline";
function rpcIdKey(id) {
  return `${typeof id}:${String(id)}`;
}
function stableSortParams(val) {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map(stableSortParams);
  const rec = val;
  const out = {};
  for (const k of Object.keys(rec).sort()) {
    if (rec[k] !== void 0) {
      Object.defineProperty(out, k, {
        value: stableSortParams(rec[k]),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
  }
  return out;
}
function computeMcpParamsHash(method, params) {
  let normalizedInput = params;
  if (method === "initialize" && params && typeof params === "object" && !Array.isArray(params)) {
    const clone = { ...params };
    delete clone.clientInfo;
    delete clone.protocolVersion;
    normalizedInput = clone;
  }
  const canonicalParams = stableSortParams(normalizedInput ?? {});
  const hash = createHash2("sha256").update(`${method}::${JSON.stringify(canonicalParams)}`).digest("hex");
  return { canonicalParams, hash };
}
var McpStdioVcr = class {
  cassettePath;
  mode;
  scrubber;
  cassette;
  options;
  shouldRecordLive;
  child = null;
  childSpawnError = null;
  dirty = false;
  consumedExchangeIndices = /* @__PURE__ */ new Set();
  inflightLive = /* @__PURE__ */ new Map();
  latestActiveReqKey = null;
  constructor(options) {
    this.cassettePath = resolveSafeCassettePath(
      options.cassettePath,
      options.cassettesRootDir
    );
    const envMode = process.env.AGENTVCR_MODE;
    const defaultMode = envMode ?? (process.env.CI === "true" || process.env.CI === "1" ? "replay" : "auto");
    this.mode = options.mode ?? defaultMode;
    this.scrubber = new CassetteScrubber(options.scrubber);
    this.options = options;
    const fileExists = existsSync3(this.cassettePath);
    this.shouldRecordLive = this.mode === "record" || this.mode === "passthrough" || (this.mode === "auto" || this.mode === "update-missing") && !fileExists;
    if (this.mode === "record" || !fileExists) {
      this.cassette = createEmptyCassette(
        basename2(this.cassettePath).replace(/\.agentvcr\.json$|\.json$/i, "")
      );
      if (this.mode === "record") this.dirty = true;
    } else {
      this.cassette = loadCassetteFile(this.cassettePath);
    }
  }
  get isReplayingOffline() {
    return !this.shouldRecordLive;
  }
  async start() {
    if (!this.shouldRecordLive) {
      return;
    }
    if (!this.options.command) {
      throw new Error(
        `[AgentVCR] MCP stdio live recording requires \`command\` (cassette not found at ${this.cassettePath})`
      );
    }
    this.childSpawnError = null;
    const proc = spawn(this.options.command, this.options.args ?? [], {
      cwd: this.options.cwd,
      env: { ...process.env, ...this.options.env },
      stdio: ["pipe", "pipe", "pipe"]
    });
    this.child = proc;
    proc.stderr.resume();
    proc.on("error", (err) => {
      this.childSpawnError = err;
      if (this.child === proc) {
        this.child = null;
      }
      for (const [, waiter] of this.inflightLive) {
        waiter.reject(err);
      }
      this.inflightLive.clear();
    });
    await new Promise((resolveSpawn, rejectSpawn) => {
      const onSpawn = () => {
        proc.removeListener("error", onErr);
        resolveSpawn();
      };
      const onErr = (err) => {
        proc.removeListener("spawn", onSpawn);
        rejectSpawn(err);
      };
      proc.once("spawn", onSpawn);
      proc.once("error", onErr);
    });
    const rl = createInterface({ input: proc.stdout });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (msg.id === void 0 || msg.id === null) {
        this.options.onNotification?.(msg);
        if (this.latestActiveReqKey) {
          const active = this.inflightLive.get(this.latestActiveReqKey);
          if (active) {
            active.bufferedNotifications.push({
              offsetMs: Math.round((performance.now() - active.startedAt) * 100) / 100,
              message: this.scrubber.scrubJsonValue(msg)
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
      if (this.mode !== "passthrough") {
        const exchange = {
          id: `mcp_${String(this.cassette.mcpExchanges.length + 1).padStart(3, "0")}`,
          recordedAt: (/* @__PURE__ */ new Date()).toISOString(),
          transport: "stdio",
          method: pending.request.method ?? "unknown",
          canonicalParamsHash: pending.canonicalParamsHash,
          canonicalParams: this.scrubber.scrubJsonValue(pending.canonicalParams),
          request: this.scrubber.scrubJsonValue(pending.request),
          notifications: pending.bufferedNotifications,
          response: this.scrubber.scrubJsonValue(msg),
          durationMs
        };
        this.cassette.mcpExchanges.push(exchange);
        this.dirty = true;
      }
      pending.resolve(msg);
    });
    proc.on("exit", (code) => {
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
  async request(method, params, explicitId) {
    const reqId = explicitId ?? this.cassette.mcpExchanges.length + this.consumedExchangeIndices.size + 1;
    const msg = {
      jsonrpc: "2.0",
      id: reqId,
      method,
      ...params !== void 0 ? { params } : {}
    };
    return this.sendMessage(msg);
  }
  /**
   * Sends a client notification (such as `notifications/initialized`).
   */
  async notify(method, params) {
    const msg = {
      jsonrpc: "2.0",
      method,
      ...params !== void 0 ? { params } : {}
    };
    await this.sendMessage(msg);
  }
  async sendMessage(msg) {
    const method = msg.method ?? "unknown";
    const { canonicalParams, hash } = computeMcpParamsHash(method, msg.params);
    const tryReplay = !this.shouldRecordLive || this.mode === "update-missing";
    if (tryReplay) {
      const hit = this.findMatchingMcpExchange(method, hash);
      if (hit) {
        for (const notif of hit.notifications) {
          this.options.onNotification?.(notif.message);
        }
        if (msg.id === void 0 || msg.id === null) {
          return null;
        }
        const recordedResp = hit.response ?? {
          jsonrpc: "2.0",
          id: msg.id,
          result: {}
        };
        return {
          ...recordedResp,
          id: msg.id
        };
      }
      if (!this.shouldRecordLive && this.mode !== "update-missing") {
        const available = this.cassette.mcpExchanges.map((e) => `${e.id}:${e.method}`).join(", ");
        throw new Error(
          `[AgentVCR] MCP replay miss for method "${method}" (paramsHash=${hash.slice(0, 12)}) in ${this.cassettePath}. Recorded exchanges: [${available}]`
        );
      }
    }
    if (!this.child) {
      await this.start();
    }
    if (!this.child) {
      throw new Error("[AgentVCR] MCP child process is not running");
    }
    if (msg.id === void 0 || msg.id === null) {
      this.child.stdin.write(JSON.stringify(msg) + "\n");
      if (this.mode !== "passthrough") {
        this.cassette.mcpExchanges.push({
          id: `mcp_${String(this.cassette.mcpExchanges.length + 1).padStart(3, "0")}`,
          recordedAt: (/* @__PURE__ */ new Date()).toISOString(),
          transport: "stdio",
          method,
          canonicalParamsHash: hash,
          canonicalParams: this.scrubber.scrubJsonValue(canonicalParams),
          request: this.scrubber.scrubJsonValue(msg),
          notifications: [],
          response: null,
          durationMs: 0
        });
        this.dirty = true;
      }
      return null;
    }
    if (this.childSpawnError) {
      throw this.childSpawnError;
    }
    const idKey = rpcIdKey(msg.id);
    return new Promise((resolveResp, rejectResp) => {
      this.inflightLive.set(idKey, {
        startedAt: performance.now(),
        request: msg,
        canonicalParams,
        canonicalParamsHash: hash,
        bufferedNotifications: [],
        resolve: resolveResp,
        reject: rejectResp
      });
      this.latestActiveReqKey = idKey;
      this.child.stdin.write(JSON.stringify(msg) + "\n");
    });
  }
  findMatchingMcpExchange(method, paramsHash) {
    for (let i = 0; i < this.cassette.mcpExchanges.length; i++) {
      const ex = this.cassette.mcpExchanges[i];
      if (ex.method === method && ex.canonicalParamsHash === paramsHash && !this.consumedExchangeIndices.has(i)) {
        this.consumedExchangeIndices.add(i);
        return ex;
      }
    }
    for (let i = 0; i < this.cassette.mcpExchanges.length; i++) {
      const ex = this.cassette.mcpExchanges[i];
      if (ex.method === method && ex.canonicalParamsHash === paramsHash) {
        return ex;
      }
    }
    return null;
  }
  async stop() {
    if (this.child) {
      const proc = this.child;
      this.child = null;
      try {
        proc.stdin.end();
      } catch {
      }
      proc.kill("SIGTERM");
      await new Promise((r) => {
        const t = setTimeout(() => {
          try {
            proc.kill("SIGKILL");
          } catch {
          }
          r();
        }, 500);
        proc.once("close", () => {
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
};
async function runMcpStdioReplayServer(cassettePath, io) {
  const input = io?.input ?? process.stdin;
  const output = io?.output ?? process.stdout;
  const vcr = new McpStdioVcr({
    cassettePath,
    mode: "replay",
    onNotification: (notif) => {
      output.write(JSON.stringify(notif) + "\n");
    }
  });
  const rl = createInterface({ input, terminal: false });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      continue;
    }
    try {
      const resp = await vcr.sendMessage(msg);
      if (resp) {
        output.write(JSON.stringify(resp) + "\n");
      }
    } catch (err) {
      if (msg.id !== void 0 && msg.id !== null) {
        const errResp = {
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: -32603,
            message: err instanceof Error ? err.message : String(err)
          }
        };
        output.write(JSON.stringify(errResp) + "\n");
      }
    }
  }
  await vcr.stop();
  return 0;
}

// src/polly-migrator.ts
import { lstatSync as lstatSync2, readdirSync, readFileSync as readFileSync2 } from "node:fs";
import { basename as basename3, dirname as dirname3, join, relative as relative2 } from "node:path";
function harHeadersToRecord(list) {
  const out = {};
  for (const h of list ?? []) {
    if (!h || typeof h.name !== "string") continue;
    const key = h.name.toLowerCase();
    const val = String(h.value ?? "");
    out[key] = out[key] ? `${out[key]}, ${val}` : val;
  }
  return out;
}
function splitHarSseTextIntoFrames(rawText, totalMs) {
  const normalized = rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const parts = normalized.split("\n\n").filter((p) => p.length > 0);
  if (parts.length <= 1) {
    return [{ offsetMs: Math.max(0, totalMs), encoding: "utf8", data: rawText }];
  }
  const perFrameMs = Math.round(Math.max(0, totalMs) / parts.length * 100) / 100;
  return parts.map((p) => ({
    offsetMs: perFrameMs,
    encoding: "utf8",
    data: `${p}

`
  }));
}
function convertPollyHarObject(har, fallbackName, options) {
  const rawRecName = har.log?._recordingName?.trim() || fallbackName;
  const safeSlug = sanitizeRecordingSlug(rawRecName);
  const scrubber = new CassetteScrubber(options?.scrubber);
  const cassette = createEmptyCassette(safeSlug);
  cassette.metadata = {
    migratedFrom: `pollyjs-har (${har.log?.creator?.name ?? "HAR"})`
  };
  let streamsReconstructed = 0;
  const entries = har.log?.entries ?? [];
  entries.forEach((entry, idx) => {
    const method = (entry.request?.method ?? "GET").toUpperCase();
    const rawUrl = entry.request?.url ?? "http://localhost/";
    const reqHeaders = harHeadersToRecord(entry.request?.headers);
    const reqBody = entry.request?.postData?.text ?? "";
    const fp = computeRequestFingerprint(
      {
        method,
        url: rawUrl,
        headers: reqHeaders,
        bodyText: reqBody
      },
      options?.canonicalizer
    );
    const respHeaders = harHeadersToRecord(entry.response?.headers);
    delete respHeaders["content-encoding"];
    delete respHeaders["content-length"];
    delete respHeaders["transfer-encoding"];
    const contentType = respHeaders["content-type"] ?? entry.response?.content?.mimeType ?? "";
    const rawRespText = entry.response?.content?.text ?? "";
    const rawRespEnc = entry.response?.content?.encoding;
    const decodedText = rawRespEnc === "base64" ? Buffer.from(rawRespText, "base64").toString("utf8") : rawRespText;
    const latencyMs = Math.max(0, Math.round((entry.time ?? 0) * 100) / 100);
    const isStream = isStreamingContentType(contentType) || fp.isStreamingRequest && decodedText.includes("data: ");
    const scrubbedReq = {
      method,
      url: scrubber.scrubUrl(rawUrl),
      headers: scrubber.scrubHeaders(reqHeaders),
      bodyText: scrubber.scrubText(reqBody)
    };
    const scrubbedFp = {
      ...fp,
      canonicalUrl: scrubber.scrubUrl(fp.canonicalUrl),
      canonicalBody: scrubber.scrubJsonValue(fp.canonicalBody),
      canonicalBodyText: scrubber.scrubText(fp.canonicalBodyText)
    };
    const scrubbedRespHeaders = scrubber.scrubHeaders(respHeaders);
    const id = `http_${String(idx + 1).padStart(3, "0")}`;
    const recordedAt = entry.startedDateTime || (/* @__PURE__ */ new Date()).toISOString();
    if (isStream) {
      const rawFrames = splitHarSseTextIntoFrames(decodedText, latencyMs);
      const scrubbedChunks = scrubber.scrubStreamChunks(rawFrames);
      const reconstructed = reconstructStreamSummary(
        scrubbedChunks,
        contentType || "text/event-stream",
        fp.dialect,
        fp.model
      );
      streamsReconstructed++;
      const rec = {
        id,
        kind: "http-stream",
        recordedAt,
        fingerprint: scrubbedFp,
        request: scrubbedReq,
        response: {
          status: entry.response?.status ?? 200,
          statusText: entry.response?.statusText ?? "OK",
          headers: scrubbedRespHeaders,
          latencyMs,
          chunks: scrubbedChunks,
          reconstructed
        }
      };
      cassette.httpInteractions.push(rec);
    } else {
      const isBinary = rawRespEnc === "base64" && (contentType.includes("octet-stream") || contentType.includes("image/"));
      const rec = {
        id,
        kind: "http-unary",
        recordedAt,
        fingerprint: scrubbedFp,
        request: scrubbedReq,
        response: {
          status: entry.response?.status ?? 200,
          statusText: entry.response?.statusText ?? "OK",
          headers: scrubbedRespHeaders,
          latencyMs,
          bodyEncoding: isBinary ? "base64" : "utf8",
          bodyText: isBinary ? rawRespText : scrubber.scrubText(decodedText)
        }
      };
      cassette.httpInteractions.push(rec);
    }
  });
  return { cassette, safeSlug, streamsReconstructed };
}
function migratePollyHarFile(harFilePath, outRootDir, options) {
  const rawJson = readFileSync2(harFilePath, "utf8");
  const har = JSON.parse(rawJson);
  const fallback = options?.relativeHint ?? basename3(dirname3(harFilePath)).replace(/_[0-9a-f]{6,}$/i, "");
  const { cassette, safeSlug, streamsReconstructed } = convertPollyHarObject(
    har,
    fallback || basename3(harFilePath, ".har"),
    options
  );
  const outRel = `${safeSlug}.agentvcr.json`;
  const outputCassettePath = resolveSafeCassettePath(outRel, outRootDir);
  saveCassetteFile(outputCassettePath, cassette);
  return {
    sourceHarPath: harFilePath,
    outputCassettePath,
    interactionsMigrated: cassette.httpInteractions.length,
    streamsReconstructed
  };
}
function walkHarFiles(dir, acc = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = lstatSync2(full);
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      walkHarFiles(full, acc);
    } else if (st.isFile() && entry.toLowerCase().endsWith(".har")) {
      acc.push(full);
    }
  }
  return acc;
}
function migratePollyDirectory(inputDir, outRootDir, options) {
  const harFiles = walkHarFiles(inputDir);
  const items = [];
  const rejectedUnsafePaths = [];
  for (const harPath of harFiles) {
    const relDir = dirname3(relative2(inputDir, harPath));
    const hint = relDir && relDir !== "." ? relDir.split(/[\\/]/).map((seg) => seg.replace(/_[0-9a-f]{6,}$/i, "")).join("/") : basename3(harPath, ".har");
    try {
      const res = migratePollyHarFile(harPath, outRootDir, {
        ...options,
        relativeHint: hint
      });
      items.push(res);
    } catch (err) {
      rejectedUnsafePaths.push({
        sourceHarPath: harPath,
        reason: err instanceof Error ? err.message : String(err)
      });
    }
  }
  return {
    migratedCount: items.length,
    rejectedUnsafePaths,
    items
  };
}

// src/vitest-jest.ts
import { existsSync as existsSync4, lstatSync as lstatSync3, readdirSync as readdirSync2, statSync } from "node:fs";
import { join as join2 } from "node:path";
function collectCassetteFiles(dirOrFile, acc = []) {
  if (!existsSync4(dirOrFile)) return acc;
  const st = statSync(dirOrFile);
  if (st.isFile()) {
    if (dirOrFile.endsWith(".json")) acc.push(dirOrFile);
    return acc;
  }
  for (const entry of readdirSync2(dirOrFile)) {
    const full = join2(dirOrFile, entry);
    const est = lstatSync3(full);
    if (est.isSymbolicLink()) continue;
    if (est.isDirectory()) {
      collectCassetteFiles(full, acc);
    } else if (est.isFile() && entry.endsWith(".agentvcr.json")) {
      acc.push(full);
    }
  }
  return acc;
}
function verifyCassetteDirectory(targetPath, options) {
  const files = collectCassetteFiles(targetPath);
  const secretFindings = [];
  const schemaErrors = [];
  const staleFiles = [];
  let totalHttpInteractions = 0;
  let totalMcpExchanges = 0;
  const maxAgeDays = options?.maxAgeDays ?? 0;
  const nowMs = Date.now();
  for (const file of files) {
    try {
      const cassette = loadCassetteFile(file);
      totalHttpInteractions += cassette.httpInteractions.length;
      totalMcpExchanges += cassette.mcpExchanges.length;
      const secrets = auditCassetteForSecrets(cassette, file, options?.customSecretPatterns);
      secretFindings.push(...secrets);
      if (maxAgeDays > 0 && cassette.updatedAt) {
        const updatedMs = Date.parse(cassette.updatedAt);
        if (Number.isFinite(updatedMs)) {
          const ageDays = Math.floor((nowMs - updatedMs) / (1e3 * 60 * 60 * 24));
          if (ageDays > maxAgeDays) {
            staleFiles.push({ cassettePath: file, ageDays });
          }
        }
      }
    } catch (err) {
      schemaErrors.push({
        cassettePath: file,
        error: err instanceof Error ? err.message : String(err)
      });
    }
  }
  const failSecrets = options?.failOnSecrets ?? true;
  const passed = schemaErrors.length === 0 && staleFiles.length === 0 && (!failSecrets || secretFindings.length === 0);
  return {
    scannedFiles: files.length,
    totalHttpInteractions,
    totalMcpExchanges,
    secretFindings,
    schemaErrors,
    staleFiles,
    passed
  };
}

// src/cli.ts
var AGENTVCR_VERSION = "0.1.1";
function parseBooleanValue(val, defaultVal) {
  if (val === void 0) return defaultVal;
  if (typeof val === "boolean") return val;
  const norm = val.trim().toLowerCase();
  if (norm === "false" || norm === "0" || norm === "no" || norm === "off") return false;
  if (norm === "true" || norm === "1" || norm === "yes" || norm === "on") return true;
  return defaultVal;
}
function parseArgs(argv) {
  const flags = /* @__PURE__ */ Object.create(null);
  const positionals = [];
  const pureBools = /* @__PURE__ */ new Set(["help", "h", "version", "v", "json", "realtime", "no-fail-on-secrets"]);
  let i = 0;
  while (i < argv.length) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq > 0) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const next = argv[i + 1];
        if (key === "fail-on-secrets") {
          if (next !== void 0 && /^(?:true|false|1|0|yes|no)$/i.test(next)) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        } else if (pureBools.has(key) || next === void 0 || /^-[A-Za-z-]/.test(next)) {
          flags[key] = true;
        } else {
          flags[key] = argv[++i];
        }
      }
    } else if (tok === "-h") {
      flags.help = true;
    } else if (tok === "-v") {
      flags.version = true;
    } else if (tok === "-o") {
      if (i + 1 < argv.length && !/^-[A-Za-z-]/.test(argv[i + 1])) {
        flags.out = argv[++i];
      } else {
        flags.out = "";
      }
    } else if (tok.startsWith("-o=")) {
      flags.out = tok.slice(3);
    } else {
      positionals.push(tok);
    }
    i++;
  }
  const command = positionals.shift() ?? (flags.version ? "version" : "help");
  return { command, positionals, flags };
}
function printHelp() {
  process.stdout.write(`agentvcr v${AGENTVCR_VERSION} \u2014 Streaming SSE, Multi-Provider LLM & MCP 2025-11-25 VCR + Polly.JS Migrator

Usage:
  agentvcr proxy --target <https://api.openai.com> --cassette <file.agentvcr.json> [--port 8787] [--mode auto|record|replay] [--realtime]
  agentvcr mcp-replay --cassette <file.agentvcr.json>
  agentvcr migrate-polly <polly-har-dir-or-file> [--out|-o <cassettes-dir>] [--json]
  agentvcr verify <cassettes-dir> [--fail-on-secrets[=true|false]|--no-fail-on-secrets] [--max-age-days 0] [--json]
  agentvcr inspect <file.agentvcr.json> [--html <timeline.html>] [--json]
  agentvcr timeline <file.agentvcr.json> [-o|--out <timeline.html>] [--json]
  agentvcr diff <base.agentvcr.json> <head.agentvcr.json> [--json]
`);
}
async function runCli(argv = process.argv.slice(2)) {
  const { command, positionals, flags } = parseArgs(argv);
  if (flags.version || command === "version") {
    process.stdout.write(`${AGENTVCR_VERSION}
`);
    return 0;
  }
  if (flags.help || command === "help") {
    printHelp();
    return 0;
  }
  try {
    switch (command) {
      case "proxy": {
        const target = typeof flags.target === "string" ? flags.target : "";
        const cassettePath = typeof flags.cassette === "string" ? flags.cassette : "";
        if (!target || !cassettePath) {
          process.stderr.write("Error: agentvcr proxy requires --target <url> and --cassette <path>\n");
          return 2;
        }
        const port = typeof flags.port === "string" ? Number(flags.port) : 8787;
        const mode = typeof flags.mode === "string" ? flags.mode : "auto";
        const proxy = new AgentVcrProxyServer({
          targetOrigin: target,
          cassettePath,
          mode,
          port,
          replayPacing: flags.realtime ? "realtime" : "instant"
        });
        const info = await proxy.start();
        process.stdout.write(
          `AgentVCR proxy listening on ${info.baseUrl} -> ${target} (mode=${mode}, cassette=${resolve2(cassettePath)})
`
        );
        await new Promise((resolveStop) => {
          const stop = () => {
            void proxy.stop().then(() => resolveStop());
          };
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
        return 0;
      }
      case "mcp-replay": {
        const cassettePath = (typeof flags.cassette === "string" ? flags.cassette : positionals[0]) ?? "";
        if (!cassettePath) {
          process.stderr.write("Error: agentvcr mcp-replay requires --cassette <file.agentvcr.json>\n");
          return 2;
        }
        return await runMcpStdioReplayServer(cassettePath);
      }
      case "migrate-polly": {
        const srcPath = positionals[0];
        const outDir = typeof flags.out === "string" && flags.out ? flags.out : "cassettes";
        if (!srcPath) {
          process.stderr.write("Error: agentvcr migrate-polly <har-dir-or-file> [--out|-o <dir>]\n");
          return 2;
        }
        if (srcPath.toLowerCase().endsWith(".har")) {
          const item = migratePollyHarFile(srcPath, outDir);
          if (flags.json) {
            process.stdout.write(
              JSON.stringify(
                { migratedCount: 1, rejectedUnsafePaths: [], items: [item] },
                null,
                2
              ) + "\n"
            );
          } else {
            process.stdout.write(
              `Migrated ${item.interactionsMigrated} interaction(s) (${item.streamsReconstructed} SSE stream(s)) -> ${item.outputCassettePath}
`
            );
          }
          return 0;
        }
        const report = migratePollyDirectory(srcPath, outDir);
        if (flags.json) {
          process.stdout.write(JSON.stringify(report, null, 2) + "\n");
        } else {
          process.stdout.write(
            `Migrated ${report.migratedCount} Polly.JS HAR archive(s) into ${resolve2(outDir)}
`
          );
          for (const rej of report.rejectedUnsafePaths) {
            process.stderr.write(`  [BLOCKED UNSAFE HAR] ${rej.sourceHarPath}: ${rej.reason}
`);
          }
        }
        return 0;
      }
      case "verify": {
        const targetDir = positionals[0] ?? "cassettes";
        const maxAgeDays = typeof flags["max-age-days"] === "string" ? Number(flags["max-age-days"]) : 0;
        if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0) {
          process.stderr.write("Error: --max-age-days must be a non-negative number\n");
          return 2;
        }
        const failOnSecrets = flags["no-fail-on-secrets"] === true ? false : parseBooleanValue(flags["fail-on-secrets"], true);
        const report = verifyCassetteDirectory(targetDir, {
          failOnSecrets,
          maxAgeDays
        });
        if (flags.json) {
          process.stdout.write(JSON.stringify(report, null, 2) + "\n");
        } else {
          process.stdout.write(
            `Verified ${report.scannedFiles} cassette(s) (${report.totalHttpInteractions} HTTP/SSE, ${report.totalMcpExchanges} MCP): ${report.passed ? "PASSED" : "FAILED"}
`
          );
          for (const sf of report.secretFindings) {
            process.stderr.write(
              `  [SECRET LEAK] ${sf.cassettePath} @ ${sf.location}: ${sf.ruleName} (${sf.preview})
`
            );
          }
          for (const se of report.schemaErrors) {
            process.stderr.write(`  [SCHEMA ERROR] ${se.cassettePath}: ${se.error}
`);
          }
          for (const st of report.staleFiles) {
            process.stderr.write(`  [STALE] ${st.cassettePath}: ${st.ageDays} days old
`);
          }
        }
        return report.passed ? 0 : 1;
      }
      case "timeline":
      case "inspect": {
        const casFile = positionals[0];
        if (!casFile) {
          process.stderr.write(
            `Error: agentvcr ${command} <file.agentvcr.json> [--html|-o timeline.html]
`
          );
          return 2;
        }
        const cassette = loadCassetteFile(casFile);
        const htmlOut = typeof flags.html === "string" ? flags.html : typeof flags.out === "string" && flags.out ? flags.out : command === "timeline" ? `${casFile.replace(/\.agentvcr\.json$|\.json$/i, "")}.timeline.html` : void 0;
        if (htmlOut) {
          const html = renderCassetteHtmlTimeline(cassette);
          const resolvedHtml = resolve2(htmlOut);
          mkdirSync3(dirname4(resolvedHtml), { recursive: true });
          writeFileSync2(resolvedHtml, html, "utf8");
          if (flags.json) {
            process.stdout.write(
              JSON.stringify(
                {
                  cassette: cassette.name,
                  htmlPath: resolvedHtml,
                  httpInteractions: cassette.httpInteractions.length,
                  mcpExchanges: cassette.mcpExchanges.length
                },
                null,
                2
              ) + "\n"
            );
          } else {
            process.stdout.write(`Exported HTML cassette timeline to ${resolvedHtml}
`);
          }
          return 0;
        }
        if (flags.json) {
          process.stdout.write(JSON.stringify(cassette, null, 2) + "\n");
        } else {
          process.stdout.write(
            [
              `Cassette: ${cassette.name} (${cassette.schemaVersion})`,
              `HTTP/SSE Interactions: ${cassette.httpInteractions.length}`,
              ...cassette.httpInteractions.map(
                (h) => `  - [${h.id}] ${h.kind} ${h.request.method} ${h.request.url} -> ${h.response.status}${h.response.reconstructed ? ` (${h.response.chunks?.length ?? 0} chunks, "${h.response.reconstructed.assembledText.slice(0, 60)}")` : ""}`
              ),
              `MCP JSON-RPC Exchanges: ${cassette.mcpExchanges.length}`,
              ...cassette.mcpExchanges.map(
                (m) => `  - [${m.id}] ${m.transport} ${m.method} (${Math.round(m.durationMs)}ms)`
              ),
              ""
            ].join("\n")
          );
        }
        return 0;
      }
      case "diff": {
        const baseFile = positionals[0];
        const headFile = positionals[1];
        if (!baseFile || !headFile) {
          process.stderr.write("Error: agentvcr diff <base.agentvcr.json> <head.agentvcr.json>\n");
          return 2;
        }
        const rep = compareCassettes(loadCassetteFile(baseFile), loadCassetteFile(headFile));
        process.stdout.write(
          flags.json ? JSON.stringify(rep, null, 2) + "\n" : formatCassetteComparisonMarkdown(rep)
        );
        return 0;
      }
      default:
        process.stderr.write(`Unknown command: ${command}
`);
        printHelp();
        return 2;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (flags.json) {
      process.stdout.write(JSON.stringify({ passed: false, error: msg }, null, 2) + "\n");
    } else {
      process.stderr.write(`agentvcr error: ${msg}
`);
    }
    return 2;
  }
}
function isDirectCliExecution(metaUrl, argv1) {
  if (!argv1) return false;
  try {
    return realpathSync2(fileURLToPath(metaUrl)) === realpathSync2(resolve2(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve2(argv1)).href;
  }
}
if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.stack ?? err.message : String(err)}
`);
      process.exitCode = 2;
    }
  );
}
export {
  AGENTVCR_VERSION,
  runCli
};
