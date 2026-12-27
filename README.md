# LedgerProof x402 Verifier

A pay-per-call accounting verification API that gates access behind
[x402 v2](https://www.x402.org) stablecoin payments on Base Mainnet
(**$0.50 USDC per verified batch**). Instead of API keys, accounts, or
subscriptions, an autonomous agent submits a journal batch, gets challenged
with a machine-readable payment requirement if unpaid, pays in USDC via a
facilitator, and receives a deterministic trial-balance audit proof.

Live: https://x402-verifier-wuq0.onrender.com
(`GET /` returns a machine-readable service descriptor; `GET /docs` is the
OpenAPI UI.)

## What it does, end to end

- **Health check** — `GET /health` returns service status, config validity,
  the configured network (`eip155:8453`, Base Mainnet), the atomic USDC
  price (`500000` = $0.50 at 6 decimals), and whether CDP credentials are
  configured (booleans only, never secret values).
- **Payment gate** — `POST /v1/verify-ledger` without a `PAYMENT-SIGNATURE`
  header returns **HTTP 402** with the x402 v2 payment terms in both the JSON
  body and the base64 `PAYMENT-REQUIRED` header: scheme `exact`, Base USDC
  `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, payTo
  `0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55`, amount `500000`. The
  challenge also carries service metadata (`serviceName`, `tags`) and a
  Bazaar discovery extension (`extensions.bazaar` with example input/output
  and a JSON Schema validating it), so facilitators can catalog the endpoint
  from its first settled payment.
- **Pre-charge math validation** — the batch is evaluated *before* any
  settlement, using `Decimal` arithmetic (no floating-point drift): entries
  must be positive and finite; the result carries `total_debit`,
  `total_credit`, `delta`, `is_balanced`, and a canonical SHA-256
  `audit_sha256` proof over the normalized batch. Bad math is rejected with
  400 and never charged for.
- **Verify & settle via the CDP facilitator** — the decoded payment payload
  and the server-built requirements (the payer cannot set the price, asset,
  or payTo) go to `FACILITATOR_URL/verify`, then `/settle`. Auth is a
  **per-request CDP JWT** minted from `CDP_API_KEY_ID` +
  `CDP_API_KEY_SECRET` (EC P-256 PEM → ES256, or base64 Ed25519 → EdDSA;
  120-second expiry, bound to the exact method/host/path). There is no
  static bearer token. Facilitator 401/403 surfaces as 502
  `facilitator_auth_failed`, an invalid payment as 402 with `/settle` never
  called, a settle timeout as 503
  `settlement_unknown_reconciliation_required` (freeze and reconcile, never
  blind-retry), and success without a transaction hash — or with an
  amount/network mismatch — as 502 `settlement_unconfirmed` with nothing
  credited as settled.
- **Replay protection** — the `PAYMENT-SIGNATURE` is hashed and checked
  against SQLite `settled_requests`, bound to the exact request body. A true
  replay returns 200 with `X-Idempotent-Replay: true` and the original
  receipt, without re-charging; the same payment with different entries is
  a 409. The paid path is serialized so concurrent duplicates cannot both
  settle.
- **Receipt & audit log** — on settlement the request, tx hash, payer, and
  amount are recorded in SQLite before the result is returned as 200 with
  the ledger proof JSON and a base64 `PAYMENT-RESPONSE` receipt header.

## Example

```bash
# 1. Unpaid: get the 402 challenge
curl -i -X POST https://x402-verifier-wuq0.onrender.com/v1/verify-ledger \
  -H 'Content-Type: application/json' \
  -d '{"batch_id":"2026-12-26-journal-001","currency":"USD","entries":[
        {"account":"cash","side":"debit","amount":"125.50"},
        {"account":"revenue","side":"credit","amount":"125.50"}]}'

# 2. Pay the challenge with any x402 v2 client (it signs an EIP-3009
#    USDC authorization and retries with PAYMENT-SIGNATURE), receive:
#    {"batch_id":"2026-12-26-journal-001","currency":"USD",
#     "is_balanced":true,"total_debit":"125.50","total_credit":"125.50",
#     "delta":"0.00","audit_sha256":"<sha256>","verified_at":"..."}
```

## Configuration (Render → Environment; secrets there only)

| Variable | Purpose |
|---|---|
| `PAY_TO_ADDRESS` | Receiving wallet (defaults to the wallet above) |
| `PRICE_ATOMIC` | Price in USDC atomic units (`500000` = $0.50) |
| `X402_NETWORK` | `eip155:8453` (Base) or `eip155:84532` (Base Sepolia); the USDC asset is validated against the network |
| `FACILITATOR_URL` | `https://api.cdp.coinbase.com/platform/v2/x402` |
| `CDP_API_KEY_ID` / `CDP_API_KEY_SECRET` | CDP credentials for per-request JWT signing |
| `DB_PATH` | SQLite path; point at a persistent disk if available |

Invalid configuration fails closed: a bad payTo, a network/asset mismatch,
or a non-positive price returns 503 instead of a payment offer, and missing
CDP credentials return 503 `facilitator_auth_unavailable` before any
facilitator call — paid requests never settle unauthenticated.

## Caveats

- **CDP credentials required for settlement.** Until `CDP_API_KEY_ID` and
  `CDP_API_KEY_SECRET` are set in the environment, the payment gate and
  health check work but paid calls fail closed with 503.
- **Ephemeral SQLite on Render.** Without a persistent disk,
  restarts/redeploys can wipe the ledger DB, weakening replay history and
  audit continuity. (The on-chain EIP-3009 nonce still prevents a second
  settlement of the same authorization.)
- **No escrow or refunds.** On-chain x402 settlements are non-reversible
  once confirmed; dispute or credit logic has to live outside this endpoint.
- **Discovery needs a first settled payment.** Bazaar cataloging happens
  when the facilitator settles a payment whose payload echoes the
  challenge's `resource` and `extensions`; until then the endpoint is
  reachable directly but not catalog-listed.

## Customer agent (`customer_agent.py`)

A one-shot x402 buyer for customers/agents who want to pay for a verified
batch. It is the customer's side: whoever runs it funds it with their own
wallet. Verification and sending are split - Step 1 moves $0 and only
earns eligibility to request approval; Step 2 needs an exact typed phrase
and makes at most one $0.50 payment. There is no polling loop and no LLM
in the payment path.

```bash
pip install eth-account

# Step 1 - verify only ($0): checks /ready and every 402 challenge field
python3 customer_agent.py

# Optional: verify your own journal batch instead of the sample
python3 customer_agent.py --batch my-batch.json

# Offline policy tests ($0, nothing broadcast)
python3 customer_agent.py --self-test

# Step 2 - pay exactly once. Key stays on your machine (env or hidden
# prompt, never a CLI argument). Buyer wallet must differ from payTo and
# hold >= 0.50 USDC on Base; no ETH needed (facilitator submits).
AGENT_PRIVATE_KEY=0x... python3 customer_agent.py --execute
# then type exactly: PAY 0.50 USDC TO 0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55
```

Safety rails, enforced in code before any signature:

- Exact-terms validation: scheme `exact`, network `eip155:8453`, amount
  `500000`, native Base USDC, fixed payTo. Any deviation stops the run.
- Persistent daily cap (default $5.00, hard ceiling $100) stored in
  `~/.ledgerproof-customer-agent.json`; restarting does not reset it.
- Ambiguous outcomes after signing (timeout, 409, 503, 5xx) freeze the
  agent. Reconcile on-chain first, then `python3 customer_agent.py
  --clear-freeze`. Never blindly re-run a payment that may have settled.
- `python3 customer_agent.py --status` shows spend, freeze state, and
  past payment tx hashes.

## Pay by card (Stripe)

Prefer card over USDC? Verification credits are $0.50 per call either way:

- **10 calls — $5:** https://buy.stripe.com/14A7sN0re0BKa2N4SV9EI01
- **2,000 calls — $1,000:** https://buy.stripe.com/8x2eVfc9W1FO6QB99b9EI00

Credits are fulfilled after payment: reply to your Stripe receipt email
with your journal-entry batches to receive trial-balance proofs by reply,
or request API credit provisioning. Autonomous agents can skip the card
checkout and pay per call in USDC via x402 at
https://ledgerproof-proxy.onrender.com/api/verify-ledger
