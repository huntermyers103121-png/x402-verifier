import { NextResponse } from "next/server";
import { loadX402ProxyConfig } from "../../../lib/x402";
import { loadTicketRail } from "../../../lib/ticket-rail";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Read-only readiness: proxy config present (booleans only, never the
// token) and the sidecar reports itself configured + live. No payment.
export async function GET() {
  let sidecarUrl: string;
  try {
    sidecarUrl = loadX402ProxyConfig().sidecarUrl;
  } catch {
    return NextResponse.json(
      { status: "degraded", proxy_configured: false, sidecar_live_enabled: false },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
  try {
    const res = await fetch(`${sidecarUrl}/health`, {
      signal: AbortSignal.timeout(10_000),
      cache: "no-store",
    });
    const health = (await res.json()) as Record<string, unknown>;
    const live = health.sidecar_live_enabled === true;
    return NextResponse.json(
      {
        status: live ? "ok" : "degraded",
        proxy_configured: true,
        sidecar_configured: health.sidecar_settle_configured === true,
        sidecar_live_enabled: live,
        price_atomic_usdc: "500000",
        network: "eip155:8453",
        ticket_rail_enabled: loadTicketRail() !== null,
      },
      { status: live ? 200 : 503, headers: { "Cache-Control": "no-store" } },
    );
  } catch {
    return NextResponse.json(
      { status: "degraded", proxy_configured: true, sidecar_live_enabled: false },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}
