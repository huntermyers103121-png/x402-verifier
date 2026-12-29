// Pattern B prepaid-credit ticket rail (fail-closed, default OFF).
//
// Flow: unpaid POST returns 402 advertising this rail + the batch's
// audit_sha256 -> agent challenge/exchange at the credits service ->
// agent re-POSTs the batch with Authorization: Bearer <ticket> ->
// this proxy redeems the ticket server-to-server (scoped redeem token,
// never the credits owner token) and only then returns the result.
// Debit happens at redeem, exactly once; redeem retry is idempotent
// on the credits side, so a lost response never double-debits.

export interface TicketRedeemResult {
  ok: boolean;
  status: number;
  redemptionId?: string;
  balanceCredits?: number;
  alreadyRedeemed?: boolean;
  error?: string;
  unknown?: boolean;
}

export interface TicketRail {
  creditsUrl: string;
  redeem: (ticket: string, auditHash: string) => Promise<TicketRedeemResult>;
}

export function loadTicketRail(
  env: Record<string, string | undefined> = process.env,
  fetchFn: typeof fetch = fetch,
): TicketRail | null {
  if (env.TICKET_RAIL_ENABLED !== "true") return null;
  const token = env.LP_TICKET_REDEEM_TOKEN ?? "";
  const creditsUrl = (env.LP_CREDITS_URL ?? "").replace(/\/$/, "");
  if (token.length < 16 || !/^https:\/\//.test(creditsUrl)) return null;
  return {
    creditsUrl,
    redeem: async (ticket, auditHash) => {
      let res: Response;
      try {
        res = await fetchFn(`${creditsUrl}/v1/tickets/redeem`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Redeem-Token": token,
          },
          body: JSON.stringify({ ticket, audit_hash: auditHash }),
          signal: AbortSignal.timeout(15_000),
          cache: "no-store",
        });
      } catch {
        // Network/timeout: the credit may or may not have debited.
        // Freeze as unknown; the agent retries the same ticket and
        // the credits service returns the original redemption.
        return { ok: false, status: 503, error: "redeem_unknown", unknown: true };
      }
      let body: Record<string, unknown> = {};
      try {
        body = (await res.json()) as Record<string, unknown>;
      } catch {
        return { ok: false, status: 503, error: "redeem_unknown", unknown: true };
      }
      if (res.ok && (body.status === "REDEEMED" || body.status === "ALREADY_REDEEMED")) {
        return {
          ok: true,
          status: 200,
          redemptionId: String(body.redemption_id ?? ""),
          balanceCredits: Number(body.balance_credits ?? 0),
          alreadyRedeemed: body.status === "ALREADY_REDEEMED",
        };
      }
      return {
        ok: false,
        status: res.status,
        error: typeof body.error === "string" ? body.error : "redeem_failed",
      };
    },
  };
}
