#!/usr/bin/env node
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { compareCassettes, formatCassetteComparisonMarkdown } from './cassette-diff.js';
import { renderCassetteHtmlTimeline } from './html-timeline.js';
import { AgentVcrProxyServer, loadCassetteFile } from './http-interceptor.js';
import { runMcpStdioReplayServer } from './mcp-vcr.js';
import { migratePollyDirectory, migratePollyHarFile } from './polly-migrator.js';
import type { VcrMode } from './types.js';
import { verifyCassetteDirectory } from './vitest-jest.js';

export const AGENTVCR_VERSION = '0.1.1';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseBooleanValue(val: string | boolean | undefined, defaultVal: boolean): boolean {
  if (val === undefined) return defaultVal;
  if (typeof val === 'boolean') return val;
  const norm = val.trim().toLowerCase();
  if (norm === 'false' || norm === '0' || norm === 'no' || norm === 'off') return false;
  if (norm === 'true' || norm === '1' || norm === 'yes' || norm === 'on') return true;
  return defaultVal;
}

function parseArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = Object.create(null) as Record<string, string | boolean>;
  const positionals: string[] = [];
  const pureBools = new Set(['help', 'h', 'version', 'v', 'json', 'realtime', 'no-fail-on-secrets']);

  let i = 0;
  while (i < argv.length) {
    const tok = argv[i]!;
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq > 0) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const next = argv[i + 1];
        if (key === 'fail-on-secrets') {
          if (next !== undefined && /^(?:true|false|1|0|yes|no)$/i.test(next)) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        } else if (pureBools.has(key) || next === undefined || /^-[A-Za-z-]/.test(next)) {
          flags[key] = true;
        } else {
          flags[key] = argv[++i]!;
        }
      }
    } else if (tok === '-h') {
      flags.help = true;
    } else if (tok === '-v') {
      flags.version = true;
    } else if (tok === '-o') {
      if (i + 1 < argv.length && !/^-[A-Za-z-]/.test(argv[i + 1]!)) {
        flags.out = argv[++i]!;
      } else {
        flags.out = '';
      }
    } else if (tok.startsWith('-o=')) {
      flags.out = tok.slice(3);
    } else {
      positionals.push(tok);
    }
    i++;
  }

  const command = positionals.shift() ?? (flags.version ? 'version' : 'help');
  return { command, positionals, flags };
}

function printHelp(): void {
  process.stdout.write(`agentvcr v${AGENTVCR_VERSION} — Streaming SSE, Multi-Provider LLM & MCP 2025-11-25 VCR + Polly.JS Migrator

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

export async function runCli(argv = process.argv.slice(2)): Promise<number> {
  const { command, positionals, flags } = parseArgs(argv);

  if (flags.version || command === 'version') {
    process.stdout.write(`${AGENTVCR_VERSION}\n`);
    return 0;
  }
  if (flags.help || command === 'help') {
    printHelp();
    return 0;
  }

  try {
    switch (command) {
      case 'proxy': {
        const target = typeof flags.target === 'string' ? flags.target : '';
        const cassettePath = typeof flags.cassette === 'string' ? flags.cassette : '';
        if (!target || !cassettePath) {
          process.stderr.write('Error: agentvcr proxy requires --target <url> and --cassette <path>\n');
          return 2;
        }
        const port = typeof flags.port === 'string' ? Number(flags.port) : 8787;
        const mode = (typeof flags.mode === 'string' ? flags.mode : 'auto') as VcrMode;
        const proxy = new AgentVcrProxyServer({
          targetOrigin: target,
          cassettePath,
          mode,
          port,
          replayPacing: flags.realtime ? 'realtime' : 'instant',
        });
        const info = await proxy.start();
        process.stdout.write(
          `AgentVCR proxy listening on ${info.baseUrl} -> ${target} (mode=${mode}, cassette=${resolve(cassettePath)})\n`,
        );
        await new Promise<void>((resolveStop) => {
          const stop = () => {
            void proxy.stop().then(() => resolveStop());
          };
          process.once('SIGINT', stop);
          process.once('SIGTERM', stop);
        });
        return 0;
      }

      case 'mcp-replay': {
        const cassettePath =
          (typeof flags.cassette === 'string' ? flags.cassette : positionals[0]) ?? '';
        if (!cassettePath) {
          process.stderr.write('Error: agentvcr mcp-replay requires --cassette <file.agentvcr.json>\n');
          return 2;
        }
        return await runMcpStdioReplayServer(cassettePath);
      }

      case 'migrate-polly': {
        const srcPath = positionals[0];
        const outDir = typeof flags.out === 'string' && flags.out ? flags.out : 'cassettes';
        if (!srcPath) {
          process.stderr.write('Error: agentvcr migrate-polly <har-dir-or-file> [--out|-o <dir>]\n');
          return 2;
        }
        if (srcPath.toLowerCase().endsWith('.har')) {
          const item = migratePollyHarFile(srcPath, outDir);
          if (flags.json) {
            process.stdout.write(
              JSON.stringify(
                { migratedCount: 1, rejectedUnsafePaths: [], items: [item] },
                null,
                2,
              ) + '\n',
            );
          } else {
            process.stdout.write(
              `Migrated ${item.interactionsMigrated} interaction(s) (${item.streamsReconstructed} SSE stream(s)) -> ${item.outputCassettePath}\n`,
            );
          }
          return 0;
        }
        const report = migratePollyDirectory(srcPath, outDir);
        if (flags.json) {
          process.stdout.write(JSON.stringify(report, null, 2) + '\n');
        } else {
          process.stdout.write(
            `Migrated ${report.migratedCount} Polly.JS HAR archive(s) into ${resolve(outDir)}\n`,
          );
          for (const rej of report.rejectedUnsafePaths) {
            process.stderr.write(`  [BLOCKED UNSAFE HAR] ${rej.sourceHarPath}: ${rej.reason}\n`);
          }
        }
        return 0;
      }

      case 'verify': {
        const targetDir = positionals[0] ?? 'cassettes';
        const maxAgeDays =
          typeof flags['max-age-days'] === 'string' ? Number(flags['max-age-days']) : 0;
        if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0) {
          process.stderr.write('Error: --max-age-days must be a non-negative number\n');
          return 2;
        }
        const failOnSecrets =
          flags['no-fail-on-secrets'] === true
            ? false
            : parseBooleanValue(flags['fail-on-secrets'], true);

        const report = verifyCassetteDirectory(targetDir, {
          failOnSecrets,
          maxAgeDays,
        });

        if (flags.json) {
          process.stdout.write(JSON.stringify(report, null, 2) + '\n');
        } else {
          process.stdout.write(
            `Verified ${report.scannedFiles} cassette(s) (${report.totalHttpInteractions} HTTP/SSE, ${report.totalMcpExchanges} MCP): ${report.passed ? 'PASSED' : 'FAILED'}\n`,
          );
          for (const sf of report.secretFindings) {
            process.stderr.write(
              `  [SECRET LEAK] ${sf.cassettePath} @ ${sf.location}: ${sf.ruleName} (${sf.preview})\n`,
            );
          }
          for (const se of report.schemaErrors) {
            process.stderr.write(`  [SCHEMA ERROR] ${se.cassettePath}: ${se.error}\n`);
          }
          for (const st of report.staleFiles) {
            process.stderr.write(`  [STALE] ${st.cassettePath}: ${st.ageDays} days old\n`);
          }
        }
        return report.passed ? 0 : 1;
      }

      case 'timeline':
      case 'inspect': {
        const casFile = positionals[0];
        if (!casFile) {
          process.stderr.write(
            `Error: agentvcr ${command} <file.agentvcr.json> [--html|-o timeline.html]\n`,
          );
          return 2;
        }
        const cassette = loadCassetteFile(casFile);
        const htmlOut =
          typeof flags.html === 'string'
            ? flags.html
            : typeof flags.out === 'string' && flags.out
              ? flags.out
              : command === 'timeline'
                ? `${casFile.replace(/\.agentvcr\.json$|\.json$/i, '')}.timeline.html`
                : undefined;

        if (htmlOut) {
          const html = renderCassetteHtmlTimeline(cassette);
          const resolvedHtml = resolve(htmlOut);
          mkdirSync(dirname(resolvedHtml), { recursive: true });
          writeFileSync(resolvedHtml, html, 'utf8');
          if (flags.json) {
            process.stdout.write(
              JSON.stringify(
                {
                  cassette: cassette.name,
                  htmlPath: resolvedHtml,
                  httpInteractions: cassette.httpInteractions.length,
                  mcpExchanges: cassette.mcpExchanges.length,
                },
                null,
                2,
              ) + '\n',
            );
          } else {
            process.stdout.write(`Exported HTML cassette timeline to ${resolvedHtml}\n`);
          }
          return 0;
        }
        if (flags.json) {
          process.stdout.write(JSON.stringify(cassette, null, 2) + '\n');
        } else {
          process.stdout.write(
            [
              `Cassette: ${cassette.name} (${cassette.schemaVersion})`,
              `HTTP/SSE Interactions: ${cassette.httpInteractions.length}`,
              ...cassette.httpInteractions.map(
                (h) =>
                  `  - [${h.id}] ${h.kind} ${h.request.method} ${h.request.url} -> ${h.response.status}${h.response.reconstructed ? ` (${h.response.chunks?.length ?? 0} chunks, "${h.response.reconstructed.assembledText.slice(0, 60)}")` : ''}`,
              ),
              `MCP JSON-RPC Exchanges: ${cassette.mcpExchanges.length}`,
              ...cassette.mcpExchanges.map(
                (m) => `  - [${m.id}] ${m.transport} ${m.method} (${Math.round(m.durationMs)}ms)`,
              ),
              '',
            ].join('\n'),
          );
        }
        return 0;
      }

      case 'diff': {
        const baseFile = positionals[0];
        const headFile = positionals[1];
        if (!baseFile || !headFile) {
          process.stderr.write('Error: agentvcr diff <base.agentvcr.json> <head.agentvcr.json>\n');
          return 2;
        }
        const rep = compareCassettes(loadCassetteFile(baseFile), loadCassetteFile(headFile));
        process.stdout.write(
          flags.json ? JSON.stringify(rep, null, 2) + '\n' : formatCassetteComparisonMarkdown(rep),
        );
        return 0;
      }

      default:
        process.stderr.write(`Unknown command: ${command}\n`);
        printHelp();
        return 2;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (flags.json) {
      process.stdout.write(JSON.stringify({ passed: false, error: msg }, null, 2) + '\n');
    } else {
      process.stderr.write(`agentvcr error: ${msg}\n`);
    }
    return 2;
  }
}

/* v8 ignore start */
function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exitCode = 2;
    },
  );
}

/* v8 ignore stop */
