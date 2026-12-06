/**
 * Dual-mode entrypoint.
 *   1. Apify Actor / Standby (the `apify` SDK is loaded dynamically, never statically).
 *   2. Standalone CLI:  node --import tsx src/main.ts https://mcp.example.com/mcp --json
 *                       node --import tsx src/main.ts --input INPUT.json
 *
 * `runHealthChecker()` is exported for unit tests and live smoke tests.
 */
import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { checkEndpoint, type EndpointOutcome } from './checkService';
import { startMcpServer } from './mcpServer';
import type { ProbeOptions } from './mcpProber';
import { PpeLedger, type LedgerSummary } from './ppeBilling';
import type { ApifyRuntimeAdapter } from './runtimeAdapter';

export const MAX_URLS_PER_RUN = 200;
export const DEFAULT_MAX_CHARGE_USD = 1;
const CONCURRENCY = 4;

export interface RunOptions {
  urls: string[];
  maxChargeUsd?: number;
  includeResources?: boolean;
  includePrompts?: boolean;
  bearerToken?: string;
  adapter?: ApifyRuntimeAdapter | null;
  /** Probe overrides (tests inject a transport/resolver here). */
  probe?: ProbeOptions;
  computeUsdPerCheck?: number;
}

export interface RunResult {
  results: EndpointOutcome[];
  billing: LedgerSummary;
  pushFailures: number;
}

export function effectiveBudget(requested: number | undefined, adapter?: ApifyRuntimeAdapter | null): number {
  const asked = typeof requested === 'number' && Number.isFinite(requested) ? requested : DEFAULT_MAX_CHARGE_USD;
  const platform = adapter?.maxTotalChargeUsd();
  return typeof platform === 'number' && Number.isFinite(platform) ? Math.min(asked, platform) : asked;
}

export function toDatasetItem(r: EndpointOutcome): Record<string, unknown> {
  return {
    input: r.input,
    status: r.status,
    billed: r.billed,
    chargedUsd: r.chargedUsd,
    message: r.message ?? null,
    ...(r.report ?? {}),
  };
}

export async function runHealthChecker(opts: RunOptions): Promise<RunResult> {
  const adapter = opts.adapter ?? null;
  const ledger = new PpeLedger({
    maxChargeUsd: effectiveBudget(opts.maxChargeUsd, adapter),
    computeUsdPerCheck: opts.computeUsdPerCheck,
    adapter,
  });
  const urls = [...new Set(opts.urls.map((u) => String(u).trim()).filter(Boolean))].slice(0, MAX_URLS_PER_RUN);
  const results: EndpointOutcome[] = new Array(urls.length);
  let next = 0;
  let pushFailures = 0;
  const probeOpts: ProbeOptions = {
    ...opts.probe,
    includeResources: opts.includeResources,
    includePrompts: opts.includePrompts,
    bearerToken: opts.bearerToken,
  };

  // Each item is pushed right after its charge settles (streaming), so a crash or
  // timeout can never leave a user billed for data they did not receive.
  const push = async (item: EndpointOutcome) => {
    if (!adapter) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await adapter.pushData([toDatasetItem(item)]);
        return;
      } catch {
        /* retry once */
      }
    }
    pushFailures++;
  };

  const worker = async () => {
    while (next < urls.length) {
      const i = next++;
      results[i] = await checkEndpoint(urls[i], ledger, probeOpts);
      await push(results[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, urls.length) }, worker));
  return { results, billing: ledger.summary(), pushFailures };
}

/* ----------------------------------------------------------- input parsing */

export interface ActorInput {
  urls: string[];
  maxChargeUsd?: number;
  includeResources: boolean;
  includePrompts: boolean;
  bearerToken?: string;
}

export function parseInput(raw: unknown): ActorInput {
  const o = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const rawList = o.urls ?? o.endpoints;
  const list = Array.isArray(rawList) ? rawList : typeof rawList === 'string' ? rawList.split(/[\s,;]+/) : [];
  const urls = list
    .map((u) => (typeof u === 'string' ? u : u && typeof u === 'object' && typeof (u as { url?: unknown }).url === 'string' ? (u as { url: string }).url : ''))
    .filter((u) => u.trim() !== '');
  return {
    urls,
    maxChargeUsd: typeof o.maxChargeUsd === 'number' ? o.maxChargeUsd : undefined,
    includeResources: o.includeResources === true,
    includePrompts: o.includePrompts === true,
    bearerToken: typeof o.bearerToken === 'string' && o.bearerToken ? o.bearerToken : undefined,
  };
}

/* --------------------------------------------------- dynamic Apify adapter */

interface ApifyActorLike {
  init(): Promise<void>;
  exit(): Promise<void>;
  getInput(): Promise<unknown>;
  pushData(items: unknown): Promise<void>;
  charge(o: { eventName: string; count: number }): Promise<{ eventChargeLimitReached?: boolean; chargedCount?: number } | undefined>;
  config?: { get(key: string): unknown };
}

/** Loads the `apify` SDK only at runtime; returns null if it is not installed. */
export async function loadApifyAdapter(env: NodeJS.ProcessEnv = process.env): Promise<ApifyRuntimeAdapter | null> {
  const pkg = 'apify';
  let Actor: ApifyActorLike | undefined;
  try {
    const mod = (await import(/* @vite-ignore */ pkg)) as { Actor?: ApifyActorLike; default?: { Actor?: ApifyActorLike } };
    Actor = mod.Actor ?? mod.default?.Actor;
  } catch {
    return null;
  }
  if (!Actor) return null;
  await Actor.init();
  const standby = () => Actor?.config?.get('metaOrigin') === 'STANDBY' || env.APIFY_META_ORIGIN === 'STANDBY';
  const cfgPort = () => Number(Actor?.config?.get('standbyPort') ?? env.ACTOR_STANDBY_PORT ?? env.ACTOR_WEB_SERVER_PORT ?? 4321);
  return {
    getInput: () => Actor!.getInput(),
    pushData: (items) => Actor!.pushData(items),
    charge: async (eventName, count) => {
      const r = await Actor!.charge({ eventName, count });
      const limit = Boolean(r?.eventChargeLimitReached);
      // Dev escape hatch: runs without PPE pricing report chargedCount 0; allow them to deliver results.
      if (env.HEALTHCHECK_ALLOW_UNBILLED === '1') return { eventChargeLimitReached: limit, chargedCount: count };
      // Missing chargedCount from the SDK is NOT assumed to mean "charged": fail closed.
      return { eventChargeLimitReached: limit, chargedCount: typeof r?.chargedCount === 'number' ? r.chargedCount : 0 };
    },
    isStandby: standby,
    standbyPort: cfgPort,
    maxTotalChargeUsd: () => {
      const v = Number(env.ACTOR_MAX_TOTAL_CHARGE_USD);
      return env.ACTOR_MAX_TOTAL_CHARGE_USD && Number.isFinite(v) ? v : undefined;
    },
    exit: () => Actor!.exit(),
  };
}

/* ------------------------------------------------------------------- CLI */

function findLocalInput(explicit?: string): unknown | undefined {
  const candidates = [explicit, 'INPUT.json', 'storage/key_value_stores/default/INPUT.json'].filter((p): p is string => Boolean(p));
  for (const p of candidates) if (existsSync(p)) return JSON.parse(readFileSync(p, 'utf8'));
  return undefined;
}

const USAGE = `mcp-server-health-checker
  node --import tsx src/main.ts <mcp-url...> [--json] [--resources] [--prompts] [--max-charge-usd=1] [--token=BEARER]
  node --import tsx src/main.ts --input INPUT.json [--json]
  (on Apify: runs as Actor / Standby MCP server on /mcp, tool: check_mcp_server)`;

export async function main(argv: string[] = process.argv.slice(2), env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const flags = argv.filter((a) => a.startsWith('--'));
  const positional = argv.filter((a) => !a.startsWith('--'));
  const flag = (name: string) => flags.find((f) => f.startsWith(`--${name}=`))?.split('=').slice(1).join('=');
  if (flags.includes('--help')) {
    console.log(USAGE);
    return 0;
  }
  const json = flags.includes('--json');
  const cliMax = flag('max-charge-usd') !== undefined ? Number(flag('max-charge-usd')) : undefined;
  const inputIdx = argv.indexOf('--input');
  const inputPath = flag('input') ?? (inputIdx >= 0 ? argv[inputIdx + 1] : undefined);
  const urlArgs = positional.filter((p) => p !== inputPath);

  const printLocal = (r: RunResult) => {
    if (json) console.log(JSON.stringify(r, null, 2));
    else {
      for (const o of r.results) {
        const rep = o.report;
        console.log(`${o.input}: ${o.status}${rep ? ` score=${rep.healthScore}/100 tools=${rep.toolCount} latency=${rep.latencyMs.average ?? '-'}ms` : ''}${o.message ? ` (${o.message})` : ''}`);
      }
      console.log(`billed $${r.billing.revenueUsd.toFixed(4)} | est. profit $${r.billing.profitUsd.toFixed(4)}`);
    }
  };

  const cliOpts = {
    includeResources: flags.includes('--resources'),
    includePrompts: flags.includes('--prompts'),
    bearerToken: flag('token') ?? env.MCP_HEALTH_BEARER_TOKEN,
  };

  // Standalone CLI: explicit URLs, or --json / --input.
  if (urlArgs.length > 0 || json || inputPath) {
    const fileInput = urlArgs.length === 0 ? findLocalInput(inputPath) : undefined;
    const parsed = urlArgs.length > 0 ? { urls: urlArgs, maxChargeUsd: cliMax, includeResources: false, includePrompts: false } : parseInput(fileInput);
    if (parsed.urls.length === 0) {
      console.error(USAGE);
      return 2;
    }
    printLocal(
      await runHealthChecker({
        urls: parsed.urls,
        maxChargeUsd: cliMax ?? parsed.maxChargeUsd,
        includeResources: cliOpts.includeResources || parsed.includeResources,
        includePrompts: cliOpts.includePrompts || parsed.includePrompts,
        bearerToken: cliOpts.bearerToken ?? ('bearerToken' in parsed ? parsed.bearerToken : undefined),
      }),
    );
    return 0;
  }

  // Apify mode (dynamic SDK import) with local JSON fallback.
  const adapter = await loadApifyAdapter(env);
  if (!adapter) {
    const parsed = parseInput(findLocalInput());
    if (parsed.urls.length === 0) {
      console.error(USAGE);
      return 2;
    }
    printLocal(await runHealthChecker({ ...parsed }));
    return 0;
  }
  if (adapter.isStandby()) {
    // Long-lived container: no lifetime cap of our own. The platform's per-run limit
    // (ACTOR_MAX_TOTAL_CHARGE_USD, eventChargeLimitReached, chargedCount) is authoritative.
    const platformCap = adapter.maxTotalChargeUsd();
    const ledger = new PpeLedger({
      maxChargeUsd: typeof platformCap === 'number' ? platformCap : Number.POSITIVE_INFINITY,
      allowUnbounded: typeof platformCap !== 'number',
      adapter,
    });
    const srv = await startMcpServer(adapter.standbyPort(), { ledger });
    console.log(`MCP server listening on :${srv.port} (POST /mcp)`);
    return new Promise<number>(() => undefined); // run until the platform stops the container
  }
  const input = parseInput(await adapter.getInput());
  if (input.urls.length === 0) {
    console.error('Input "urls" is empty.');
    await adapter.exit();
    return 2;
  }
  const result = await runHealthChecker({ ...input, adapter });
  console.log(`Done: ${result.results.length} endpoints, billed $${result.billing.revenueUsd.toFixed(4)}`);
  await adapter.exit();
  return 0;
}

const invoked = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (invoked && import.meta.url === invoked) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      console.error(err);
      process.exitCode = 1;
    },
  );
}
