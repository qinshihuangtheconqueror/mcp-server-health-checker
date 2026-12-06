/**
 * Minimal stateless MCP server (JSON-RPC 2.0 over HTTP POST) for Apify Standby.
 * Methods: initialize, ping, tools/list, tools/call (check_mcp_server).
 * Every tools/call goes through checkEndpoint(): SSRF guard + PPE budget guard.
 */
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { checkEndpoint, type EndpointOutcome } from './checkService';
import type { ProbeOptions } from './mcpProber';
import type { PpeLedger } from './ppeBilling';

export const MCP_PATH = '/mcp';
export const SERVER_INFO = { name: 'mcp-server-health-checker', version: '0.1.0' } as const;
const SUPPORTED_PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_REQUEST_BYTES = 64 * 1024;
const MAX_BATCH = 10;
const MAX_IN_FLIGHT = 8;

export const CHECK_TOOL = {
  name: 'check_mcp_server',
  description:
    'Health-check and audit any public HTTP / Streamable-HTTP MCP server URL at protocol level (JSON-RPC 2.0): initialize -> tools/list [-> resources/list, prompts/list]. Returns latency (ms), protocolVersion, serverInfo, tool count, per-tool inputSchema validity, honest authRequired detection (401/403 are reported, never bypassed), a deterministic 0-100 MCP Health Score and an issues list. Public endpoints only (SSRF-guarded). Billed $0.01 per endpoint checked.',
  inputSchema: {
    type: 'object',
    properties: {
      url: { type: 'string', description: 'Public MCP server endpoint URL, e.g. "https://mcp.example.com/mcp".', maxLength: 2048 },
      includeResources: { type: 'boolean', description: 'Also call resources/list.', default: false },
      includePrompts: { type: 'boolean', description: 'Also call prompts/list.', default: false },
      bearerToken: { type: 'string', description: 'Optional token for YOUR OWN protected server; sent only to the requested origin, never stored.', maxLength: 4096 },
    },
    required: ['url'],
    additionalProperties: false,
  },
  annotations: { title: 'Check MCP server health', readOnlyHint: true, destructiveHint: false, openWorldHint: true },
} as const;

type JsonRpcId = string | number | null;
export interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: JsonRpcId;
  method?: unknown;
  params?: unknown;
}
export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface McpServerDeps {
  ledger: PpeLedger;
  /** Probe overrides (tests inject a transport/resolver here). */
  probe?: ProbeOptions;
}

const rpcError = (id: JsonRpcId, code: number, message: string): JsonRpcResponse => ({ jsonrpc: '2.0', id, error: { code, message } });

function toolResult(payload: unknown, isError: boolean) {
  return { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload, isError };
}

const isErrorOutcome = (o: EndpointOutcome): boolean =>
  o.status === 'blocked' || o.status === 'skipped_budget' || o.status === 'withheld_limit_reached' || o.status === 'withheld_billing_error';

export function createMcpHandler(deps: McpServerDeps) {
  let inFlight = 0;

  async function callTool(params: unknown): Promise<{ result?: unknown; error?: { code: number; message: string } }> {
    const p = (params ?? {}) as { name?: unknown; arguments?: unknown };
    if (p.name !== CHECK_TOOL.name) return { error: { code: -32602, message: `Unknown tool: ${String(p.name)}` } };
    const args = (p.arguments ?? {}) as { url?: unknown; includeResources?: unknown; includePrompts?: unknown; bearerToken?: unknown };
    if (typeof args.url !== 'string' || args.url.trim() === '' || args.url.length > 2048) {
      return { error: { code: -32602, message: 'Invalid params: "url" (non-empty string) is required' } };
    }
    if (inFlight >= MAX_IN_FLIGHT) {
      return { result: toolResult({ status: 'error', billed: false, chargedUsd: 0, message: 'server busy, retry shortly' }, true) };
    }
    inFlight++;
    try {
      const outcome = await checkEndpoint(args.url.trim(), deps.ledger, {
        ...deps.probe,
        includeResources: args.includeResources === true,
        includePrompts: args.includePrompts === true,
        bearerToken: typeof args.bearerToken === 'string' && args.bearerToken ? args.bearerToken.slice(0, 4096) : undefined,
      });
      const summary = deps.ledger.summary();
      return {
        result: toolResult(
          { ...outcome, billing: { remainingBudgetUsd: summary.remainingBudgetUsd, revenueUsd: summary.revenueUsd } },
          isErrorOutcome(outcome),
        ),
      };
    } finally {
      inFlight--;
    }
  }

  async function handleRpc(msg: unknown): Promise<JsonRpcResponse | null> {
    if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return rpcError(null, -32600, 'Invalid Request');
    const req = msg as JsonRpcRequest;
    const isNotification = !('id' in req) || req.id === undefined;
    const id: JsonRpcId = isNotification ? null : (req.id as JsonRpcId);
    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') return rpcError(id, -32600, 'Invalid Request');
    const respond = (result: unknown): JsonRpcResponse | null => (isNotification ? null : { jsonrpc: '2.0', id, result });

    switch (req.method) {
      case 'initialize': {
        const asked = (req.params as { protocolVersion?: unknown } | undefined)?.protocolVersion;
        const protocolVersion = typeof asked === 'string' && SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS[0];
        return respond({
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO,
          instructions: 'Call check_mcp_server with a public MCP endpoint URL. Billed per endpoint checked.',
        });
      }
      case 'ping':
        return respond({});
      case 'tools/list':
        return respond({ tools: [CHECK_TOOL] });
      case 'tools/call': {
        const out = await callTool(req.params);
        if (out.error) return isNotification ? null : rpcError(id, out.error.code, out.error.message);
        return respond(out.result);
      }
      default:
        if (req.method.startsWith('notifications/')) return null;
        return isNotification ? null : rpcError(id, -32601, `Method not found: ${req.method}`);
    }
  }

  async function handleBody(raw: string): Promise<{ status: number; payload: unknown | null }> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { status: 400, payload: rpcError(null, -32700, 'Parse error') };
    }
    if (Array.isArray(parsed)) {
      if (parsed.length === 0 || parsed.length > MAX_BATCH) {
        return { status: 400, payload: rpcError(null, -32600, `Batch must contain 1-${MAX_BATCH} requests`) };
      }
      const out = (await Promise.all(parsed.map(handleRpc))).filter((r): r is JsonRpcResponse => r !== null);
      return out.length ? { status: 200, payload: out } : { status: 202, payload: null };
    }
    const res = await handleRpc(parsed);
    return res ? { status: 200, payload: res } : { status: 202, payload: null };
  }

  const server = http.createServer((req, res) => {
    void route(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rpcError(null, -32603, 'Internal error')));
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 60_000;

  async function route(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const path = (req.url ?? '/').split('?')[0];
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (path === MCP_PATH || path === `${MCP_PATH}/`) {
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST', 'content-type': 'application/json' });
        res.end(JSON.stringify(rpcError(null, -32600, 'Use POST with a JSON-RPC 2.0 body')));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const c of req) {
        size += (c as Buffer).length;
        if (size > MAX_REQUEST_BYTES) {
          json(413, rpcError(null, -32600, 'Request too large'));
          req.destroy();
          return;
        }
        chunks.push(c as Buffer);
      }
      const { status, payload } = await handleBody(Buffer.concat(chunks).toString('utf8'));
      if (payload === null) {
        res.writeHead(status);
        res.end();
      } else json(status, payload);
      return;
    }
    if (req.method === 'GET' && (path === '/' || path === '/health')) {
      // Apify Standby readiness probe + simple health check.
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
      return;
    }
    json(404, { error: 'not_found', hint: `MCP endpoint is POST ${MCP_PATH}` });
  }

  return { handleRpc, handleBody, server };
}

export async function startMcpServer(
  port: number,
  deps: McpServerDeps,
  host = '0.0.0.0',
): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  const { server } = createMcpHandler(deps);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const actual = (server.address() as AddressInfo).port;
  return { server, port: actual, close: () => new Promise<void>((r) => server.close(() => r())) };
}
