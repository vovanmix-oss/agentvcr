import type { AgentVcrCassetteFile } from './types.js';

/**
 * Single-file offline Interactive HTML Cassette Timeline, SSE Chunk Stream &
 * MCP JSON-RPC Inspector (`agentvcr inspect <cassette> --html timeline.html`).
 */

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function safeJson(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');
}

export function renderCassetteHtmlTimeline(cassette: AgentVcrCassetteFile): string {
  const title = escapeHtml(`AgentVCR Cassette Inspector — ${cassette.name}`);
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
          '<div style="font-size:11px;color:var(--muted);margin-top:4px;font-family:var(--mono)">' + esc(it.data.id) + ' · ' + Math.round(it.data.durationMs) + 'ms</div>' +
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
      el.innerHTML = '<h3>MCP Exchange · ' + esc(m.method) + '</h3>' +
        '<div><strong>Request JSON-RPC</strong><div class="code-block">' + esc(JSON.stringify(m.request, null, 2)) + '</div></div>' +
        (m.notifications && m.notifications.length ? '<div style="margin-top:12px"><strong>Server Notifications (' + m.notifications.length + ')</strong><div class="code-block">' + esc(JSON.stringify(m.notifications, null, 2)) + '</div></div>' : '') +
        '<div style="margin-top:12px"><strong>Response JSON-RPC</strong><div class="code-block">' + esc(JSON.stringify(m.response, null, 2)) + '</div></div>';
      return;
    }
    const h = it.data;
    let html = '<h3>' + esc(h.request.method) + ' ' + esc(h.request.url) + '</h3>' +
      '<div style="font-family:var(--mono);font-size:12px;color:var(--muted)">Fingerprint: ' + esc(h.fingerprint.hash.slice(0, 20)) + ' · Dialect: ' + esc(h.fingerprint.dialect) + (h.fingerprint.model ? ' · Model: ' + esc(h.fingerprint.model) : '') + '</div>';

    if (h.response.reconstructed) {
      const r = h.response.reconstructed;
      html += '<div style="margin-top:14px"><strong>Reconstructed Stream Output (' + (h.response.chunks || []).length + ' chunks · TTFT ' + r.ttftMs + 'ms · Total ' + r.totalStreamMs + 'ms)</strong>' +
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
