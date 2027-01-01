import type { AgentVcrCassetteFile, RecordedHttpInteraction } from './types.js';

/**
 * Semantic Cassette Diff Analyzer (`compareCassettes` & `agentvcr diff`):
 * Compares two `.agentvcr.json` cassette snapshots across prompt refactors or
 * SDK upgrades—reporting added/removed/unchanged interactions, reconstructed
 * assistant text & tool-call diffs, and stream latency/chunk deltas.
 */

export interface CassetteInteractionDiff {
  hash: string;
  status: 'unchanged' | 'response-changed' | 'added' | 'removed';
  method: string;
  url: string;
  model: string | null;
  baseOutputPreview?: string;
  headOutputPreview?: string;
  latencyDeltaMs?: number;
}

export interface CassetteComparisonReport {
  baseName: string;
  headName: string;
  baseHttpCount: number;
  headHttpCount: number;
  baseMcpCount: number;
  headMcpCount: number;
  addedCount: number;
  removedCount: number;
  responseChangedCount: number;
  unchangedCount: number;
  httpDiffs: CassetteInteractionDiff[];
  mcpDiffs: Array<{
    method: string;
    hash: string;
    status: 'unchanged' | 'response-changed' | 'added' | 'removed';
  }>;
}

function summarizeResponseOutput(entry: RecordedHttpInteraction): string {
  if (entry.response.reconstructed) {
    const r = entry.response.reconstructed;
    const tools = r.toolCalls.map((t) => `${t.name}(${t.argumentsJson})`).join(', ');
    return [r.assembledText, tools ? `[tools: ${tools}]` : ''].filter(Boolean).join(' ').trim();
  }
  return (entry.response.bodyText ?? '').slice(0, 300);
}

export function compareCassettes(
  base: AgentVcrCassetteFile,
  head: AgentVcrCassetteFile,
): CassetteComparisonReport {
  const baseByHash = new Map<string, RecordedHttpInteraction>();
  for (const h of base.httpInteractions) {
    if (!baseByHash.has(h.fingerprint.hash)) {
      baseByHash.set(h.fingerprint.hash, h);
    }
  }
  const headByHash = new Map<string, RecordedHttpInteraction>();
  for (const h of head.httpInteractions) {
    if (!headByHash.has(h.fingerprint.hash)) {
      headByHash.set(h.fingerprint.hash, h);
    }
  }

  const allHashes = [...new Set([...baseByHash.keys(), ...headByHash.keys()])];
  const httpDiffs: CassetteInteractionDiff[] = [];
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
        status: 'added',
        method: h.request.method,
        url: h.request.url,
        model: h.fingerprint.model,
        headOutputPreview: summarizeResponseOutput(h),
      });
    } else if (b && !h) {
      removedCount++;
      httpDiffs.push({
        hash,
        status: 'removed',
        method: b.request.method,
        url: b.request.url,
        model: b.fingerprint.model,
        baseOutputPreview: summarizeResponseOutput(b),
      });
    } else if (b && h) {
      const bOut = summarizeResponseOutput(b);
      const hOut = summarizeResponseOutput(h);
      const changed = bOut !== hOut || b.response.status !== h.response.status;
      if (changed) responseChangedCount++;
      else unchangedCount++;
      httpDiffs.push({
        hash,
        status: changed ? 'response-changed' : 'unchanged',
        method: h.request.method,
        url: h.request.url,
        model: h.fingerprint.model,
        baseOutputPreview: bOut,
        headOutputPreview: hOut,
        latencyDeltaMs: Math.round((h.response.latencyMs - b.response.latencyMs) * 100) / 100,
      });
    }
  }

  const baseMcp = new Map(base.mcpExchanges.map((m) => [`${m.method}:${m.canonicalParamsHash}`, m]));
  const headMcp = new Map(head.mcpExchanges.map((m) => [`${m.method}:${m.canonicalParamsHash}`, m]));
  const allMcpKeys = [...new Set([...baseMcp.keys(), ...headMcp.keys()])];
  const mcpDiffs: CassetteComparisonReport['mcpDiffs'] = [];

  for (const key of allMcpKeys) {
    const b = baseMcp.get(key);
    const h = headMcp.get(key);
    if (!b && h) {
      addedCount++;
      mcpDiffs.push({ method: h.method, hash: h.canonicalParamsHash, status: 'added' });
    } else if (b && !h) {
      removedCount++;
      mcpDiffs.push({ method: b.method, hash: b.canonicalParamsHash, status: 'removed' });
    } else if (b && h) {
      const same = JSON.stringify(b.response?.result) === JSON.stringify(h.response?.result);
      if (same) unchangedCount++;
      else responseChangedCount++;
      mcpDiffs.push({
        method: h.method,
        hash: h.canonicalParamsHash,
        status: same ? 'unchanged' : 'response-changed',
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
    mcpDiffs,
  };
}

export function formatCassetteComparisonMarkdown(report: CassetteComparisonReport): string {
  const lines = [
    `## AgentVCR Cassette Diff: \`${report.baseName}\` -> \`${report.headName}\``,
    '',
    `- **HTTP/SSE Interactions:** ${report.baseHttpCount} -> ${report.headHttpCount}`,
    `- **MCP JSON-RPC Exchanges:** ${report.baseMcpCount} -> ${report.headMcpCount}`,
    `- **Summary:** +${report.addedCount} added, -${report.removedCount} removed, ~${report.responseChangedCount} changed, =${report.unchangedCount} unchanged`,
    '',
  ];

  for (const d of report.httpDiffs) {
    if (d.status === 'unchanged') continue;
    lines.push(`- **[${d.status.toUpperCase()}]** \`${d.method} ${d.url}\`${d.model ? ` (${d.model})` : ''}`);
    if (d.baseOutputPreview) lines.push(`  - Base: ${d.baseOutputPreview.slice(0, 140)}`);
    if (d.headOutputPreview) lines.push(`  - Head: ${d.headOutputPreview.slice(0, 140)}`);
  }

  return lines.join('\n') + '\n';
}
