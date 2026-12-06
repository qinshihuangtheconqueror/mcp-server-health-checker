# MCP Server Health Checker & Schema Auditor

**Is your MCP server actually up, spec-conformant and agent-ready?** Paste any public MCP endpoint URL and get a deterministic **0-100 MCP Health Score**, latency, protocol version, server info, tool count, per-tool `inputSchema` validity, honest auth detection and an issues list. Pure protocol-level JSON-RPC 2.0 - no HTML scraping, no brittle selectors.

Runs as a **Standby MCP server** (tool `check_mcp_server`, endpoint `/mcp`) so AI agents and MCP directories can call it directly, as a **batch Actor** (list of URLs -> dataset), and as a **CLI** with `--json`.

## What it checks

For every URL it runs the real MCP handshake over HTTP / Streamable HTTP (JSON and `text/event-stream` responses):

1. `initialize` -> protocolVersion, serverInfo, capabilities, `Mcp-Session-Id`
2. `notifications/initialized`
3. `tools/list` (follows pagination)
4. optional `resources/list` and `prompts/list`

and reports:

| Field | Meaning |
|---|---|
| `status` | `healthy`, `degraded`, `unhealthy`, `auth_required`, `unreachable`, `blocked` |
| `healthScore` | deterministic 0-100 (see below) |
| `latencyMs` | per-call and average latency |
| `protocolVersion`, `serverInfo`, `capabilities` | from `initialize` |
| `toolCount`, `validToolCount`, `invalidToolCount`, `tools[]` | every tool must have a name and a valid object `inputSchema` |
| `authRequired`, `auth` | honest 401/403 reporting incl. `WWW-Authenticate` - **never bypassed** |
| `issues[]` | `{severity, code, message, tool?}` - errors, warnings, info |

### Health score (100 points, fully deterministic)

| Component | Points |
|---|---|
| `initialize` returns a valid JSON-RPC result | 30 |
| Known MCP protocolVersion | 5 |
| serverInfo name + version | 5 |
| `tools/list` answers | 20 |
| At least one tool | 5 |
| Schema validity (share of tools with name + valid object inputSchema, unique names) | 20 |
| Tool descriptions present | 5 |
| Latency (avg <=500 ms: 10, <=1.5 s: 7, <=3 s: 4, <=8 s: 1) | 10 |
| Penalty: a list the server declares but fails to answer | -5 each |

`healthy` = score >= 85 and no error-severity issue. Endpoints that require authentication cannot be audited without credentials, so they get `status: "auth_required"` and a score capped at 50 (`scoreBasis: "auth_limited"`). Optionally supply your **own** bearer token to audit your own protected server; it is sent only to the requested origin (dropped on cross-origin redirects) and never stored.

## Pricing (Pay-Per-Event)

| Event | Price |
|---|---|
| `endpoint-checked` | **$0.01** per endpoint checked ($10 / 1,000) |

* You are **not** billed for URLs refused by the SSRF guard or hostnames that do not resolve.
* Honest verdicts are billed: healthy, degraded, unhealthy, `auth_required` and `unreachable` (a "your server is down" answer is the product).
* `maxChargeUsd` is a hard cap: budget is reserved before probing, so parallel checks can never overshoot, and no endpoint is probed once the next $0.01 would exceed it.
* If the platform does not confirm the charge (`chargedCount` lower than requested / limit reached) the report is **withheld** - you never receive data you were not charged for.
* Results stream into the dataset one endpoint at a time.

## Safety

Public endpoints only. The SSRF guard blocks private, loopback, link-local and cloud-metadata addresses (including decimal / hex / octal / short-form IPv4, IPv6, IPv4-mapped IPv6), non-HTTP schemes, credentials in URLs and unusual ports (only 80, 443, 8080, 8443). Redirects are followed manually and **re-validated on every hop**; DNS answers are checked before and again at connect time (DNS-rebinding safe). 8 s per request, 25 s per endpoint, 1.5 MB response cap.

## Usage

### Standby / MCP

Add the Actor's Standby URL (`https://<user>--mcp-server-health-checker.apify.actor/mcp`) to any MCP client, then call:

```json
{ "name": "check_mcp_server", "arguments": { "url": "https://mcp.example.com/mcp", "includeResources": true } }
```

### Batch

```json
{ "urls": ["https://mcp.example.com/mcp", "https://other.example.org/mcp"], "includePrompts": true, "maxChargeUsd": 1 }
```

### CLI

```bash
npm install
node --import tsx src/main.ts https://mcp.example.com/mcp --json
node --import tsx src/main.ts --input INPUT.json --json
```

### Example output (abridged)

```json
{
  "url": "https://mcp.example.com/mcp",
  "status": "healthy",
  "healthScore": 100,
  "authRequired": false,
  "latencyMs": { "initialize": 143, "toolsList": 91, "average": 117 },
  "protocolVersion": "2025-06-18",
  "serverInfo": { "name": "example", "version": "1.2.3" },
  "toolCount": 2,
  "validToolCount": 2,
  "issues": []
}
```

## License

MIT (c) 2026 Huy Le Hoang
