import { existsSync, lstatSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { AgentVcrSession, loadCassetteFile } from './http-interceptor.js';
import {
  auditCassetteForSecrets,
  resolveSafeCassettePath,
  sanitizeRecordingSlug,
} from './security.js';
import type {
  AgentVcrSessionOptions,
  CassetteVerifyReport,
  VcrMode,
} from './types.js';

/**
 * Ergonomic Vitest / Jest / Node `node:test` wrapper (`withVcr` & `createVcrSuite`)
 * plus CI Cassette Hygiene & Secret-Leak Gate (`verifyCassetteDirectory`).
 */

export function resolveDefaultVcrMode(explicit?: VcrMode): VcrMode {
  if (explicit) return explicit;
  const envMode = process.env.AGENTVCR_MODE as VcrMode | undefined;
  if (envMode) return envMode;
  if (process.env.CI === 'true' || process.env.CI === '1') {
    return 'replay';
  }
  return 'auto';
}

/**
 * Wraps an async test or agent workflow in an isolated `AgentVcrSession`, automatically
 * restoring `fetch` and `node:http`/`https` hooks and saving recorded cassettes on completion.
 */
export async function withVcr<T>(
  nameOrOptions: string | AgentVcrSessionOptions,
  fn: (session: AgentVcrSession) => Promise<T>,
  extraOptions?: Partial<Omit<AgentVcrSessionOptions, 'cassettePath'>>,
): Promise<T> {
  let opts: AgentVcrSessionOptions;
  if (typeof nameOrOptions === 'string') {
    const rootDir = extraOptions?.cassettesRootDir ?? 'cassettes';
    const slug = sanitizeRecordingSlug(nameOrOptions);
    const relFile = slug.endsWith('.agentvcr.json') ? slug : `${slug}.agentvcr.json`;
    const cassettePath = resolveSafeCassettePath(relFile, rootDir);
    opts = {
      ...extraOptions,
      cassettePath,
      cassettesRootDir: rootDir,
      mode: resolveDefaultVcrMode(extraOptions?.mode),
    };
  } else {
    opts = {
      ...nameOrOptions,
      mode: resolveDefaultVcrMode(nameOrOptions.mode),
    };
  }

  const session = new AgentVcrSession(opts).start();
  try {
    return await fn(session);
  } finally {
    await session.stop();
  }
}

export function createVcrSuite(defaults: {
  cassettesRootDir: string;
  mode?: VcrMode;
  strictUnusedEntries?: boolean;
  canonicalizer?: AgentVcrSessionOptions['canonicalizer'];
  scrubber?: AgentVcrSessionOptions['scrubber'];
}) {
  return {
    run<T>(testTitle: string, fn: (session: AgentVcrSession) => Promise<T>): Promise<T> {
      return withVcr(testTitle, fn, defaults);
    },
  };
}

function collectCassetteFiles(dirOrFile: string, acc: string[] = []): string[] {
  if (!existsSync(dirOrFile)) return acc;
  const st = statSync(dirOrFile);
  if (st.isFile()) {
    if (dirOrFile.endsWith('.json')) acc.push(dirOrFile);
    return acc;
  }
  for (const entry of readdirSync(dirOrFile)) {
    const full = join(dirOrFile, entry);
    const est = lstatSync(full);
    if (est.isSymbolicLink()) continue;
    if (est.isDirectory()) {
      collectCassetteFiles(full, acc);
    } else if (est.isFile() && entry.endsWith('.agentvcr.json')) {
      acc.push(full);
    }
  }
  return acc;
}

export function verifyCassetteDirectory(
  targetPath: string,
  options?: {
    failOnSecrets?: boolean;
    maxAgeDays?: number;
    customSecretPatterns?: Array<{ name: string; regex: RegExp }>;
  },
): CassetteVerifyReport {
  const files = collectCassetteFiles(targetPath);
  const secretFindings: CassetteVerifyReport['secretFindings'] = [];
  const schemaErrors: CassetteVerifyReport['schemaErrors'] = [];
  const staleFiles: CassetteVerifyReport['staleFiles'] = [];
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
          const ageDays = Math.floor((nowMs - updatedMs) / (1000 * 60 * 60 * 24));
          if (ageDays > maxAgeDays) {
            staleFiles.push({ cassettePath: file, ageDays });
          }
        }
      }
    } catch (err) {
      schemaErrors.push({
        cassettePath: file,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const failSecrets = options?.failOnSecrets ?? true;
  const passed =
    schemaErrors.length === 0 &&
    staleFiles.length === 0 &&
    (!failSecrets || secretFindings.length === 0);

  return {
    scannedFiles: files.length,
    totalHttpInteractions,
    totalMcpExchanges,
    secretFindings,
    schemaErrors,
    staleFiles,
    passed,
  };
}
