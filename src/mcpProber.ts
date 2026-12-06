/**
 * Protocol-level MCP endpoint prober (JSON-RPC 2.0 over HTTP / Streamable HTTP).
 *
 * Flow: initialize -> notifications/initialized -> tools/list (paginated)
 *       [-> resources/list] [-> prompts/list]
 * Zero HTML parsing: every verdict derives from JSON-RPC responses. Every hop
 * goes through the SSRF-hardened `safeFetch`. 401/403 are reported honestly as
 * `authRequired` and NEVER bypassed (a caller-supplied bearer token is only
 * ever sent to the originally requested origin).
 */
import { safeFetch, type Resolver, type SafeFetchResult, type Transport } from './ssrfGuard';

export const CLIENT_INFO = { name: 'mcp-server-health-checker', version: '0.1.0' } as const;
export const CLIENT_PROTOCOL_VERSION = '2025-06-18';
export const KNOWN_PROTOCOL_VERSIONS: readonly string[] = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
export const MAX_LIST_PAGES = 5;
export const MAX_TOOLS = 500;
export const MAX_TOOLS_IN_REPORT = 200;
export const PROBE_DEADLINE_MS = 25_000;
const MAX_SCHEMA_DEPTH = 8;
const JSON_SCHEMA_TYPES = new Set(['string', 'number', 'integer', 'boolean', 'object', 'array', 'null']);

export type Severity = 'error' | 'warning' | 'info';
export interface HealthIssue {
  severity: Severity;
  code: string;
  message: string;
  tool?: string;
}

export type HealthStatus = 'healthy' | 'degraded' | 'unhealthy' | 'auth_required' | 'unreachable' | 'blocked';

export interface ToolSummary {
  name: string | null;
  description: string | null;
  valid: boolean;
  propertyCount: number;
  requiredCount: number;
  issues: string[];
}

export interface McpHealthReport {
  url: string;
  finalUrl: string;
  checkedAt: string;
  status: HealthStatus;
  /** Deterministic 0-100 score (see `computeHealthScore`). */
  healthScore: number;
  scoreBasis: 'full' | 'auth_limited' | 'none';
  reachable: boolean;
  authRequired: boolean;
  auth: { httpStatus: number; wwwAuthenticate: string | null; tokenSupplied: boolean } | null;
  httpStatus: number | null;
  transport: 'json' | 'sse' | null;
  sessionManaged: boolean;
  latencyMs: {
    initialize: number | null;
    toolsList: number | null;
    resourcesList: number | null;
    promptsList: number | null;
    average: number | null;
    total: number;
  };
  protocolVersion: string | null;
  protocolVersionKnown: boolean;
  serverInfo: { name: string | null; version: string | null; title: string | null } | null;
  capabilities: string[];
  toolCount: number;
  validToolCount: number;
  invalidToolCount: number;
  toolsTruncated: boolean;
  tools: ToolSummary[];
  resourceCount: number | null;
  promptCount: number | null;
  issues: HealthIssue[];
  issueSummary: Record<Severity, number>;
  redirects: string[];
  blockReason: string | null;
  /** Machine-readable failure class when nothing could be probed. */
  failure: 'ssrf_blocked' | 'dns_failed' | 'timeout' | 'connection_failed' | 'not_mcp' | null;
}

export interface ProbeOptions {
  transport?: Transport;
  resolver?: Resolver;
  /** Per-request timeout (default 8000 ms, from the SSRF guard). */
  timeoutMs?: number;
  /** Total wall-clock budget of one probe (default 25 s). */
  deadlineMs?: number;
  includeResources?: boolean;
  includePrompts?: boolean;
  /** Optional caller-owned bearer token; sent only to the original origin. */
  bearerToken?: string;
  now?: () => number;
  clock?: () => Date;
}

/* ------------------------------------------------------------------ scoring */

export function latencyPoints(ms: number | null): number {
  if (ms === null) return 0;
  if (ms <= 500) return 10;
  if (ms <= 1500) return 7;
  if (ms <= 3000) return 4;
  if (ms <= 8000) return 1;
  return 0;
}

export interface ScoreInput {
  initializeOk: boolean;
  protocolKnown: boolean;
  serverInfoOk: boolean;
  toolsListOk: boolean;
  toolCount: number;
  validToolCount: number;
  describedToolCount: number;
  averageLatencyMs: number | null;
  /** Optional lists the server advertises in `capabilities` but that fail to answer. */
  declaredListFailures: number;
}

/**
 * 100 = initialize 30 + protocol 5 + serverInfo 5 + tools/list 20 + >=1 tool 5
 *       + schema validity 20 + descriptions 5 + latency 10; -5 per broken declared list.
 */
export function computeHealthScore(s: ScoreInput): number {
  let score = 0;
  if (s.initializeOk) score += 30;
  if (s.protocolKnown) score += 5;
  if (s.serverInfoOk) score += 5;
  if (s.toolsListOk) score += 20;
  if (s.toolCount > 0) {
    score += 5;
    score += Math.round((20 * s.validToolCount) / s.toolCount);
    score += Math.round((5 * s.describedToolCount) / s.toolCount);
  }
  score += latencyPoints(s.averageLatencyMs);
  score -= 5 * s.declaredListFailures;
  return Math.max(0, Math.min(100, score));
}

/* --------------------------------------------------------- tool validation */

const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function checkSchemaNode(node: unknown, path: string, out: HealthIssue[], tool: string, depth: number): void {
  if (typeof node === 'boolean') return;
  if (!isPlainObject(node)) {
    out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path} must be an object or boolean` });
    return;
  }
  if (depth > MAX_SCHEMA_DEPTH) return;
  const t = node.type;
  if (t !== undefined) {
    const types = Array.isArray(t) ? t : [t];
    if (types.length === 0 || !types.every((x) => typeof x === 'string' && JSON_SCHEMA_TYPES.has(x))) {
      out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path}.type is not a valid JSON Schema type` });
    }
  }
  if (node.enum !== undefined && !Array.isArray(node.enum)) {
    out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path}.enum must be an array` });
  }
  if (node.properties !== undefined) {
    if (!isPlainObject(node.properties)) {
      out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path}.properties must be an object` });
    } else {
      for (const [k, v] of Object.entries(node.properties)) checkSchemaNode(v, `${path}.properties.${k}`, out, tool, depth + 1);
    }
  }
  if (node.items !== undefined) {
    if (Array.isArray(node.items)) node.items.forEach((it, i) => checkSchemaNode(it, `${path}.items[${i}]`, out, tool, depth + 1));
    else checkSchemaNode(node.items, `${path}.items`, out, tool, depth + 1);
  }
  if (node.required !== undefined && !(Array.isArray(node.required) && node.required.every((r) => typeof r === 'string'))) {
    out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path}.required must be an array of strings` });
  }
  if (node.additionalProperties !== undefined && typeof node.additionalProperties !== 'boolean' && !isPlainObject(node.additionalProperties)) {
    out.push({ severity: 'error', code: 'tool_schema_invalid', tool, message: `${path}.additionalProperties must be boolean or object` });
  }
}

export interface ToolValidation {
  summary: ToolSummary;
  issues: HealthIssue[];
}

/** Checks one `tools/list` entry: name, description and a valid object inputSchema. */
export function validateTool(tool: unknown, index: number): ToolValidation {
  const issues: HealthIssue[] = [];
  const label = isPlainObject(tool) && typeof tool.name === 'string' && tool.name.trim() ? tool.name : `#${index}`;
  const push = (severity: Severity, code: string, message: string) => issues.push({ severity, code, message, tool: label });
  let name: string | null = null;
  let description: string | null = null;
  let propertyCount = 0;
  let requiredCount = 0;
  if (!isPlainObject(tool)) {
    push('error', 'tool_invalid', 'tool entry is not an object');
  } else {
    if (typeof tool.name !== 'string' || tool.name.trim() === '') push('error', 'tool_name_missing', 'tool has no non-empty string "name"');
    else {
      name = tool.name;
      if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name)) push('info', 'tool_name_nonstandard', 'tool name should match [A-Za-z0-9_.-]{1,128}');
    }
    if (typeof tool.description === 'string' && tool.description.trim()) description = tool.description;
    else push('warning', 'tool_description_missing', 'tool has no description (agents choose tools by description)');
    const schema = tool.inputSchema;
    if (schema === undefined || schema === null) push('error', 'tool_schema_missing', 'tool has no inputSchema');
    else if (!isPlainObject(schema)) push('error', 'tool_schema_invalid', 'inputSchema must be a JSON object');
    else {
      if (schema.type !== 'object') push('error', 'tool_schema_invalid', 'inputSchema.type must be "object"');
      const before = issues.length;
      checkSchemaNode(schema, 'inputSchema', issues, label, 0);
      for (let i = before; i < issues.length; i++) issues[i].tool = label;
      if (isPlainObject(schema.properties)) {
        propertyCount = Object.keys(schema.properties).length;
        if (Array.isArray(schema.required)) {
          requiredCount = schema.required.length;
          const missing = schema.required.filter((r) => typeof r === 'string' && !(r in (schema.properties as object)));
          if (missing.length) push('warning', 'tool_required_undefined', `required lists undefined propert${missing.length > 1 ? 'ies' : 'y'}: ${missing.join(', ')}`);
        }
      } else if (Array.isArray(schema.required)) requiredCount = schema.required.length;
    }
    if (tool.outputSchema !== undefined && (!isPlainObject(tool.outputSchema) || tool.outputSchema.type !== 'object')) {
      push('warning', 'tool_output_schema_invalid', 'outputSchema, when present, must be an object schema');
    }
  }
  const valid = !issues.some((i) => i.severity === 'error');
  return {
    issues,
    summary: {
      name,
      description: description ? description.slice(0, 200) : null,
      valid,
      propertyCount,
      requiredCount,
      issues: issues.map((i) => i.code),
    },
  };
}

/* ---------------------------------------------------------------- JSON-RPC */

export function parseSseMessages(text: string): unknown[] {
  const out: unknown[] = [];
  for (const ev of text.split(/\r?\n\r?\n/)) {
    const data = ev
      .split(/\r?\n/)
      .filter((l) => l.startsWith('data:'))
      .map((l) => l.slice(5).replace(/^ /, ''))
      .join('\n');
    if (!data.trim()) continue;
    try {
      out.push(JSON.parse(data));
    } catch {
      /* ignore non-JSON events */
    }
  }
  return out;
}

type RpcId = number;
type RpcOutcome =
  | { kind: 'result'; result: unknown; httpStatus: number; ms: number; transport: 'json' | 'sse'; res: SafeFetchResult; jsonrpcOk: boolean }
  | { kind: 'rpc_error'; code: number; message: string; httpStatus: number; ms: number; res: SafeFetchResult }
  | { kind: 'auth'; httpStatus: number; ms: number; wwwAuthenticate: string | null; res: SafeFetchResult }
  | { kind: 'http_error'; httpStatus: number; ms: number; res: SafeFetchResult }
  | { kind: 'malformed'; detail: string; httpStatus: number; ms: number; res: SafeFetchResult }
  | { kind: 'blocked'; message: string; reason: string | null; ms: number; res: SafeFetchResult }
  | { kind: 'network'; code: string; message: string; ms: number; res: SafeFetchResult };

function classify(res: SafeFetchResult, id: RpcId, ms: number): RpcOutcome {
  if (res.error) {
    if (res.error.code === 'ssrf_blocked') return { kind: 'blocked', message: res.error.message, reason: res.error.reason ?? null, ms, res };
    return { kind: 'network', code: res.error.reason === 'dns_failed' ? 'dns_failed' : res.error.code, message: res.error.message, ms, res };
  }
  const status = res.status ?? 0;
  if (status === 401 || status === 403) {
    return { kind: 'auth', httpStatus: status, ms, wwwAuthenticate: res.headers['www-authenticate'] ?? null, res };
  }
  const ct = res.contentType ?? '';
  const body = res.body;
  let candidates: unknown[] = [];
  let transport: 'json' | 'sse' = 'json';
  if (/event-stream/i.test(ct) || /^\s*(event|data|id|retry):/.test(body)) {
    transport = 'sse';
    candidates = parseSseMessages(body);
  } else if (body.trim()) {
    try {
      const parsed: unknown = JSON.parse(body);
      candidates = Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      if (status >= 400) return { kind: 'http_error', httpStatus: status, ms, res };
      return { kind: 'malformed', detail: res.truncated ? 'response truncated at 1.5 MB' : 'response body is not valid JSON', httpStatus: status, ms, res };
    }
  }
  const msgs = candidates.filter(isPlainObject);
  const msg = msgs.find((m) => m.id === id) ?? msgs.find((m) => m.id === null && 'error' in m);
  if (!msg) {
    if (status >= 400) return { kind: 'http_error', httpStatus: status, ms, res };
    return { kind: 'malformed', detail: body.trim() ? 'no JSON-RPC response matching the request id' : `empty response body (HTTP ${status})`, httpStatus: status, ms, res };
  }
  if (isPlainObject(msg.error)) {
    return {
      kind: 'rpc_error',
      code: typeof msg.error.code === 'number' ? msg.error.code : 0,
      message: typeof msg.error.message === 'string' ? msg.error.message : 'unknown error',
      httpStatus: status,
      ms,
      res,
    };
  }
  if (!('result' in msg)) return { kind: 'malformed', detail: 'JSON-RPC message has neither result nor error', httpStatus: status, ms, res };
  if (status >= 400) return { kind: 'http_error', httpStatus: status, ms, res };
  if (res.truncated) return { kind: 'malformed', detail: 'response truncated at 1.5 MB', httpStatus: status, ms, res };
  return { kind: 'result', result: msg.result, httpStatus: status, ms, transport, res, jsonrpcOk: msg.jsonrpc === '2.0' };
}

/* ------------------------------------------------------------------ prober */

const isString = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

export async function probeMcpServer(rawUrl: string, opts: ProbeOptions = {}): Promise<McpHealthReport> {
  const clockNow = opts.now ?? (() => performance.now());
  const wallStart = clockNow();
  const deadlineAt = Date.now() + (opts.deadlineMs ?? PROBE_DEADLINE_MS);
  const issues: HealthIssue[] = [];
  const add = (severity: Severity, code: string, message: string, tool?: string) => issues.push({ severity, code, message, ...(tool ? { tool } : {}) });

  const report: McpHealthReport = {
    url: rawUrl,
    finalUrl: rawUrl,
    checkedAt: (opts.clock ?? (() => new Date()))().toISOString(),
    status: 'unreachable',
    healthScore: 0,
    scoreBasis: 'none',
    reachable: false,
    authRequired: false,
    auth: null,
    httpStatus: null,
    transport: null,
    sessionManaged: false,
    latencyMs: { initialize: null, toolsList: null, resourcesList: null, promptsList: null, average: null, total: 0 },
    protocolVersion: null,
    protocolVersionKnown: false,
    serverInfo: null,
    capabilities: [],
    toolCount: 0,
    validToolCount: 0,
    invalidToolCount: 0,
    toolsTruncated: false,
    tools: [],
    resourceCount: null,
    promptCount: null,
    issues,
    issueSummary: { error: 0, warning: 0, info: 0 },
    redirects: [],
    blockReason: null,
    failure: null,
  };

  let nextId = 1;
  let sessionId: string | undefined;
  let protocolHeader: string | undefined;
  const latencies: number[] = [];
  let jsonrpcWarned = false;

  const finish = (): McpHealthReport => {
    report.latencyMs.total = Math.round(clockNow() - wallStart);
    report.latencyMs.average = latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null;
    for (const i of issues) report.issueSummary[i.severity]++;
    return report;
  };

  async function rpc(method: string, params: unknown): Promise<RpcOutcome> {
    const id = nextId++;
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (protocolHeader) headers['mcp-protocol-version'] = protocolHeader;
    if (sessionId) headers['mcp-session-id'] = sessionId;
    if (opts.bearerToken) headers.authorization = `Bearer ${opts.bearerToken}`;
    const t0 = clockNow();
    const res = await safeFetch(rawUrl, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      headers,
      transport: opts.transport,
      resolver: opts.resolver,
      timeoutMs: opts.timeoutMs,
      deadlineAt,
    });
    const ms = Math.round(clockNow() - t0);
    report.finalUrl = res.finalUrl;
    report.redirects = res.redirects;
    const out = classify(res, id, ms);
    if (out.kind === 'result' || out.kind === 'rpc_error') {
      latencies.push(ms);
      report.reachable = true;
      report.httpStatus = out.httpStatus;
      if (out.kind === 'result') {
        report.transport = report.transport ?? out.transport;
        if (!out.jsonrpcOk && !jsonrpcWarned) {
          jsonrpcWarned = true;
          add('warning', 'jsonrpc_version_invalid', 'response is missing "jsonrpc": "2.0"');
        }
      }
    } else if ('httpStatus' in out) {
      report.reachable = true;
      report.httpStatus = out.httpStatus;
    }
    return out;
  }

  // ---- 1. initialize -------------------------------------------------------
  const init = await rpc('initialize', { protocolVersion: CLIENT_PROTOCOL_VERSION, capabilities: {}, clientInfo: CLIENT_INFO });

  switch (init.kind) {
    case 'blocked':
      report.status = 'blocked';
      report.failure = 'ssrf_blocked';
      report.blockReason = init.reason;
      add('error', 'ssrf_blocked', `URL refused by SSRF guard: ${init.message}`);
      return finish();
    case 'network': {
      report.status = 'unreachable';
      report.failure = init.code === 'dns_failed' ? 'dns_failed' : init.code === 'timeout' ? 'timeout' : 'connection_failed';
      add('error', report.failure === 'timeout' ? 'timeout' : 'unreachable', `endpoint not reachable: ${init.message}`);
      return finish();
    }
    case 'auth':
      return finishAuth(init, 'initialize');
    case 'http_error':
      report.status = 'unhealthy';
      report.healthScore = 10;
      report.scoreBasis = 'full';
      report.failure = 'not_mcp';
      add('error', 'http_error', `HTTP ${init.httpStatus} on JSON-RPC POST${init.httpStatus === 404 || init.httpStatus === 405 ? ' (wrong path, or a legacy SSE-only transport that does not accept POST)' : ''}`);
      return finish();
    case 'malformed':
      report.status = 'unhealthy';
      report.healthScore = 10;
      report.scoreBasis = 'full';
      report.failure = 'not_mcp';
      add('error', 'response_not_jsonrpc', `initialize returned a non JSON-RPC response: ${init.detail}`);
      return finish();
    case 'rpc_error':
      report.status = 'unhealthy';
      report.healthScore = 15;
      report.scoreBasis = 'full';
      add('error', 'rpc_error_initialize', `initialize failed with JSON-RPC error ${init.code}: ${init.message}`);
      return finish();
    case 'result':
      break;
  }

  function finishAuth(o: Extract<RpcOutcome, { kind: 'auth' }>, stage: string): McpHealthReport {
    report.authRequired = true;
    report.auth = { httpStatus: o.httpStatus, wwwAuthenticate: o.wwwAuthenticate, tokenSupplied: Boolean(opts.bearerToken) };
    report.status = 'auth_required';
    report.scoreBasis = 'auth_limited';
    report.healthScore = 40 + latencyPoints(o.ms);
    add(
      'warning',
      opts.bearerToken ? 'auth_rejected' : 'auth_required',
      opts.bearerToken
        ? `HTTP ${o.httpStatus} on ${stage}: the supplied bearer token was rejected`
        : `HTTP ${o.httpStatus} on ${stage}: endpoint requires authentication; schema audit not possible (never bypassed)`,
    );
    if (o.wwwAuthenticate) add('info', 'www_authenticate', `WWW-Authenticate: ${o.wwwAuthenticate.slice(0, 300)}`);
    return finish();
  }

  // ---- 2. validate initialize result ----------------------------------------
  const ir = isPlainObject(init.result) ? init.result : {};
  if (!isPlainObject(init.result)) add('error', 'initialize_result_invalid', 'initialize result is not an object');
  report.transport = init.transport;
  const pv = ir.protocolVersion;
  if (!isString(pv)) add('error', 'protocol_version_missing', 'initialize result has no protocolVersion');
  else {
    report.protocolVersion = pv;
    report.protocolVersionKnown = KNOWN_PROTOCOL_VERSIONS.includes(pv);
    if (!report.protocolVersionKnown) add('warning', 'protocol_version_unknown', `protocolVersion "${pv}" is not a published MCP revision`);
  }
  const si = ir.serverInfo;
  let serverInfoOk = false;
  if (isPlainObject(si) && isString(si.name) && isString(si.version)) {
    serverInfoOk = true;
    report.serverInfo = { name: si.name, version: si.version, title: isString(si.title) ? si.title : null };
  } else {
    add('warning', 'server_info_missing', 'initialize result lacks serverInfo.name / serverInfo.version');
    if (isPlainObject(si)) report.serverInfo = { name: isString(si.name) ? si.name : null, version: isString(si.version) ? si.version : null, title: null };
  }
  const caps = isPlainObject(ir.capabilities) ? ir.capabilities : null;
  if (!caps) add('warning', 'capabilities_missing', 'initialize result lacks a capabilities object');
  else report.capabilities = Object.keys(caps).sort();
  const declares = (k: string) => caps !== null && k in caps;

  sessionId = init.res.headers['mcp-session-id'];
  report.sessionManaged = Boolean(sessionId);
  const negotiated: string = report.protocolVersionKnown && typeof pv === 'string' ? pv : CLIENT_PROTOCOL_VERSION;
  protocolHeader = negotiated;

  // ---- 3. initialized notification (best effort, result ignored) -------------
  await safeFetch(rawUrl, {
    method: 'POST',
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    headers: {
      'content-type': 'application/json',
      'mcp-protocol-version': negotiated,
      ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
      ...(opts.bearerToken ? { authorization: `Bearer ${opts.bearerToken}` } : {}),
    },
    transport: opts.transport,
    resolver: opts.resolver,
    timeoutMs: opts.timeoutMs,
    deadlineAt,
  }).catch(() => undefined);
  report.latencyMs.initialize = init.ms;

  // ---- 4. tools/list (paginated) ----------------------------------------------
  let toolsListOk = false;
  let authBlocked: Extract<RpcOutcome, { kind: 'auth' }> | null = null;
  const rawTools: unknown[] = [];
  let cursor: string | undefined;
  let toolMs = 0;
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const o = await rpc('tools/list', cursor ? { cursor } : {});
    if (o.kind === 'result') {
      toolMs += o.ms;
      const r = isPlainObject(o.result) ? o.result : null;
      if (!r || !Array.isArray(r.tools)) {
        add('error', 'tools_list_invalid', 'tools/list result has no "tools" array');
        break;
      }
      toolsListOk = true;
      rawTools.push(...r.tools);
      cursor = isString(r.nextCursor) ? r.nextCursor : undefined;
      if (!cursor) break;
      if (page === MAX_LIST_PAGES - 1) add('info', 'tools_pagination_capped', `stopped after ${MAX_LIST_PAGES} pages`);
    } else if (o.kind === 'auth') {
      authBlocked = o;
      break;
    } else if (o.kind === 'rpc_error') {
      add(o.code === -32601 ? (declares('tools') ? 'error' : 'warning') : 'error', o.code === -32601 ? 'tools_list_unsupported' : 'tools_list_failed', `tools/list failed with JSON-RPC error ${o.code}: ${o.message}`);
      break;
    } else {
      const detail = o.kind === 'malformed' ? o.detail : o.kind === 'http_error' ? `HTTP ${o.httpStatus}` : o.kind === 'network' || o.kind === 'blocked' ? o.message : 'unknown';
      add('error', 'tools_list_failed', `tools/list failed: ${detail}`);
      break;
    }
  }
  if (toolMs > 0 || toolsListOk) report.latencyMs.toolsList = toolMs;

  if (authBlocked) {
    add('warning', 'tools_auth_required', `initialize is open but tools/list returned HTTP ${authBlocked.httpStatus}: tools require authentication (never bypassed)`);
    report.authRequired = true;
    report.auth = { httpStatus: authBlocked.httpStatus, wwwAuthenticate: authBlocked.wwwAuthenticate, tokenSupplied: Boolean(opts.bearerToken) };
  }

  // ---- 5. tool validation --------------------------------------------------------
  let tools = rawTools;
  if (tools.length > MAX_TOOLS) {
    tools = tools.slice(0, MAX_TOOLS);
    add('warning', 'tools_capped', `server lists more than ${MAX_TOOLS} tools; only the first ${MAX_TOOLS} were audited`);
  }
  const seen = new Map<string, number>();
  let described = 0;
  tools.forEach((t, i) => {
    const v = validateTool(t, i);
    issues.push(...v.issues);
    if (v.summary.name) {
      const n = seen.get(v.summary.name) ?? 0;
      seen.set(v.summary.name, n + 1);
      if (n === 1) {
        issues.push({ severity: 'error', code: 'tool_name_duplicate', tool: v.summary.name, message: 'tool name is listed more than once' });
      }
      if (n >= 1) v.summary.valid = false;
    }
    if (v.summary.description) described++;
    report.tools.push(v.summary);
  });
  report.toolCount = tools.length;
  report.validToolCount = report.tools.filter((t) => t.valid).length;
  report.invalidToolCount = report.toolCount - report.validToolCount;
  if (report.tools.length > MAX_TOOLS_IN_REPORT) {
    report.tools = report.tools.slice(0, MAX_TOOLS_IN_REPORT);
    report.toolsTruncated = true;
  }
  if (toolsListOk && tools.length === 0) add('warning', 'no_tools', 'server exposes zero tools');

  // ---- 6. optional resources / prompts -------------------------------------------------
  let declaredListFailures = 0;
  const optionalList = async (method: 'resources/list' | 'prompts/list', key: 'resources' | 'prompts', capability: string): Promise<{ count: number | null; ms: number | null }> => {
    const o = await rpc(method, {});
    if (o.kind === 'result') {
      const r = isPlainObject(o.result) ? o.result : null;
      if (r && Array.isArray(r[key])) return { count: (r[key] as unknown[]).length, ms: o.ms };
      add('error', `${key}_list_invalid`, `${method} result has no "${key}" array`);
      declaredListFailures++;
      return { count: null, ms: o.ms };
    }
    if (o.kind === 'rpc_error' && o.code === -32601 && !declares(capability)) {
      add('info', `${key}_unsupported`, `server does not implement ${method} (capability not declared)`);
      return { count: null, ms: null };
    }
    if (o.kind === 'auth') {
      add('warning', `${key}_auth_required`, `${method} returned HTTP ${o.httpStatus}`);
      return { count: null, ms: null };
    }
    add('warning', `${key}_list_failed`, `${method} failed${declares(capability) ? ' although the capability is declared' : ''}`);
    if (declares(capability)) declaredListFailures++;
    return { count: null, ms: null };
  };
  if (opts.includeResources) {
    const r = await optionalList('resources/list', 'resources', 'resources');
    report.resourceCount = r.count;
    report.latencyMs.resourcesList = r.ms;
  }
  if (opts.includePrompts) {
    const r = await optionalList('prompts/list', 'prompts', 'prompts');
    report.promptCount = r.count;
    report.latencyMs.promptsList = r.ms;
  }

  // ---- 7. latency findings, score, status -------------------------------------------------
  const avg = latencies.length ? latencies.reduce((a, b) => a + b, 0) / latencies.length : null;
  if (avg !== null && avg > 8000) add('error', 'very_slow_response', `average response time ${Math.round(avg)} ms (> 8000 ms)`);
  else if (avg !== null && avg > 3000) add('warning', 'slow_response', `average response time ${Math.round(avg)} ms (> 3000 ms)`);

  report.healthScore = computeHealthScore({
    initializeOk: true,
    protocolKnown: report.protocolVersionKnown,
    serverInfoOk,
    toolsListOk,
    toolCount: report.toolCount,
    validToolCount: report.validToolCount,
    describedToolCount: described,
    averageLatencyMs: avg,
    declaredListFailures,
  });
  report.scoreBasis = authBlocked ? 'auth_limited' : 'full';
  if (authBlocked) {
    report.healthScore = Math.min(report.healthScore, 50);
    report.status = 'auth_required';
  } else if (report.healthScore >= 85 && !issues.some((i) => i.severity === 'error')) report.status = 'healthy';
  else if (report.healthScore >= 50) report.status = 'degraded';
  else report.status = 'unhealthy';
  return finish();
}

/** A verdict is billable unless nothing was probed because of OUR guard or a typo'd hostname. */
export function isBillableVerdict(r: Pick<McpHealthReport, 'status' | 'failure'>): boolean {
  return r.status !== 'blocked' && r.failure !== 'dns_failed';
}
