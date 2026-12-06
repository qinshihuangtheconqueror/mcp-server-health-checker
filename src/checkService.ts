/**
 * One billable endpoint check = reserve budget -> probe -> settle charge.
 *
 * Billing rules (`endpoint-checked`, $0.01):
 *  - Budget is reserved BEFORE any network traffic; no budget => no probe, no charge.
 *  - Not billed: URLs refused by the SSRF guard / invalid URLs, and hostnames that do not resolve.
 *  - Billed: every other verdict, including honest "unreachable", "auth_required" and "unhealthy".
 *  - If the platform confirms fewer events than requested (chargedCount gating) the report
 *    is WITHHELD: users never receive data they were not charged for.
 */
import { isBillableVerdict, probeMcpServer, type HealthStatus, type McpHealthReport, type ProbeOptions } from './mcpProber';
import type { PpeLedger } from './ppeBilling';

export type CheckStatus = HealthStatus | 'skipped_budget' | 'withheld_limit_reached' | 'withheld_billing_error';

export interface EndpointOutcome {
  input: string;
  status: CheckStatus;
  billed: boolean;
  chargedUsd: number;
  message?: string;
  report?: McpHealthReport;
}

export type ProbeFn = (url: string, opts: ProbeOptions) => Promise<McpHealthReport>;

export async function checkEndpoint(
  input: string,
  ledger: PpeLedger,
  probeOpts: ProbeOptions = {},
  probe: ProbeFn = probeMcpServer,
): Promise<EndpointOutcome> {
  const reservation = ledger.reserve('endpoint-checked', 1);
  if (!reservation) {
    return {
      input,
      status: 'skipped_budget',
      billed: false,
      chargedUsd: 0,
      message: `not checked: the next $${ledger.priceUsd('endpoint-checked')} charge would exceed the run's budget / platform limit`,
    };
  }
  let report: McpHealthReport;
  try {
    report = await probe(input, probeOpts);
  } catch (e) {
    ledger.release(reservation);
    return { input, status: 'unreachable', billed: false, chargedUsd: 0, message: `probe crashed (not billed): ${(e as Error).message}` };
  }
  ledger.recordCompute(ledger.computeUsdPerCheck);
  if (!isBillableVerdict(report)) {
    ledger.release(reservation);
    return { input, status: report.status, billed: false, chargedUsd: 0, message: report.issues[0]?.message, report };
  }
  const outcome = await ledger.commit(reservation, input);
  if (outcome.charged) return { input, status: report.status, billed: true, chargedUsd: outcome.usd, report };
  return {
    input,
    status: outcome.reason === 'adapter_error' ? 'withheld_billing_error' : 'withheld_limit_reached',
    billed: false,
    chargedUsd: 0,
    message: `result withheld, charge not confirmed (${outcome.reason}${outcome.message ? `: ${outcome.message}` : ''})`,
  };
}

/** True when the outcome carries a report the caller may deliver. */
export const hasDeliverableReport = (o: EndpointOutcome): o is EndpointOutcome & { report: McpHealthReport } => o.report !== undefined;
