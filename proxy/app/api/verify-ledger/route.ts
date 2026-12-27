import { NextRequest, NextResponse } from "next/server";
import { handleVerifyLedger } from "../../../lib/handler";
import { settleX402 } from "../../../lib/x402";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid_json" }, { status: 400 });
  }
  try {
    const result = await handleVerifyLedger({
      body,
      paymentSignature: req.headers.get("payment-signature"),
      resourceUrl: req.url,
      settle: (sig, audit) => settleX402(sig, audit),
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
