import { NextRequest, NextResponse } from "next/server";
import { handleVerifyLedger } from "../../../lib/handler";
import { settleX402 } from "../../../lib/x402";
import { loadTicketRail } from "../../../lib/ticket-rail";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Discovery probes (x402dash, PayAI catalog crawler, directory checkers)
// use GET/HEAD and must reach the same 402 challenge an unpaid POST gets.
// No payment signature or ticket is honored here: GET/HEAD never settles,
// it only advertises the exact payment terms.
async function discoveryChallenge(req: NextRequest) {
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  const proto = req.headers.get("x-forwarded-proto") ?? "https";
  const resourceUrl = host
    ? `${proto}://${host}/api/verify-ledger`
    : req.url;
  try {
    const result = await handleVerifyLedger({
      body: { entries: [] },
      paymentSignature: null,
      resourceUrl,
      settle: (sig, audit) => settleX402(sig, audit),
      ticket: null,
      ticketRail: loadTicketRail(),
    });
    return NextResponse.json(result.body, {
      status: result.status,
      headers: { ...result.headers, "Cache-Control": "no-store" },
    });
  } catch {
    return NextResponse.json(
      { error: "proxy_misconfigured", settlement_unknown: false },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}

export async function GET(req: NextRequest) {
  return discoveryChallenge(req);
}

export async function HEAD(req: NextRequest) {
  return discoveryChallenge(req);
}

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid_json" }, { status: 400 });
  }
  // Behind Render's proxy req.url carries the internal host
  // (localhost:10000); the 402 resource must be the public URL payers
  // echo back for facilitator discovery.
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  const proto = req.headers.get("x-forwarded-proto") ?? "https";
  const resourceUrl = host
    ? `${proto}://${host}/api/verify-ledger`
    : req.url;
  try {
    const result = await handleVerifyLedger({
      body,
      paymentSignature: req.headers.get("payment-signature"),
      resourceUrl,
      settle: (sig, audit) => settleX402(sig, audit),
      ticket: (() => {
        const auth = req.headers.get("authorization") ?? "";
        return auth.startsWith("Bearer ") ? auth.slice(7) : null;
      })(),
      ticketRail: loadTicketRail(),
    });
    return NextResponse.json(result.body, {
      status: result.status,
      headers: { ...result.headers, "Cache-Control": "no-store" },
    });
  } catch {
    // Config errors (missing sidecar env) land here. Fail closed:
    // no paid result, no settlement attempted by this process.
    return NextResponse.json(
      { error: "proxy_misconfigured", settlement_unknown: false },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}
