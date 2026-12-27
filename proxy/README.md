# LedgerProof proxy (Next.js)

Public pay-per-call front door that settles through the Python sidecar
(`POST /settle` on the LedgerProof verifier, live-on since Dec 26, 2026).
This app holds no wallet key; it holds only the shared sidecar token.

- `POST /api/verify-ledger` — validates and evaluates the journal batch
  server-side (400, nothing charged, on bad input). Unpaid: pure x402 v2
  402 challenge, $0.50 USDC on Base, `PAYMENT-REQUIRED` header. Paid
  (`PAYMENT-SIGNATURE` header): proxy forwards to the sidecar and returns
  the audit result only on a validated receipt, with `PAYMENT-RESPONSE`.
  Ambiguity returns 503 `settlement_unknown` — never re-sign.
- `GET /api/health` — proxy config booleans + sidecar live state.
  No secrets in output.
- Stripe rail is NOT wired in this deployment (`stripeMode: "off"`);
  accepts[] stays pure x402.

Env (server-only): `X402_SIDECAR_URL`, `X402_SIDECAR_TOKEN` (same value
as the verifier's Render env), `X402_PAY_TO_ADDRESS`,
`X402_AMOUNT_ATOMIC=500000`.

Tests: `npm test` (handler, mocked). Build: `npm ci && npm run build`.
Deploy: Render web service from `render.yaml` (free plan); set
`X402_SIDECAR_TOKEN` in the service env to the verifier's token value.
