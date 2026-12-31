# CardRips — FastAPI skeleton

Software only. It models the operational flows; it does **not** hold real
graded cards, move real money, or satisfy licensing, banking, KYC-provider,
gambling/sweepstakes, tax, or consumer-protection requirements. Those belong
to a properly formed legal entity with counsel — a randomized paid pack with
a cash buyback is exactly the kind of product regulators look at closely, so
get that advice *before* taking a dollar, not after.

## What's built (all 4 areas from the spec)

| Area | Where |
|---|---|
| 1. Full FastAPI skeleton | `app/main.py`, `app/api/`, `app/models/`, `app/config.py`, `app/database.py` |
| 2. Inventory + Reveal | `app/models/{pack,card,inventory}.py`, `app/services/{inventory,reveal}.py`, `app/api/{packs,reveal}.py` |
| 3. Money side | `app/models/ledger.py`, `app/services/{ledger,buyback,kyc}.py`, `app/api/cash.py` |
| 4. Specific features | Provably-fair reveal, 3-day vault + auto-sell (`app/services/vault.py`, `app/tasks/vault_autosell.py`), FMV oracle placeholder (`app/services/fmv.py`), KYC-gated withdrawals, shipping requests, JWT auth, admin inventory loading, demo seed |

## Safety properties (the parts that matter)

- **Integer cents everywhere.** No floats near money.
- **Atomic rip.** Balance check, ledger debit, inventory claim, ownership
  row, and reveal audit row commit in one transaction or not at all.
  Sold-out and insufficient-balance rips charge nothing.
- **Idempotency everywhere money moves.** Replayed deposits, rips,
  withdrawals, and sell-backs return the original result and move nothing
  twice. Buyback credit is keyed to the ownership row itself, so the
  auto-sell job and a manual sell-back can never both pay.
- **Provably fair, honestly scoped.** `GET /reveal/commitment` publishes
  `SHA256(server_seed)` before a rip; the draw is
  `HMAC_SHA256(server_seed, "client_seed:nonce:pack_id")` over the available
  pool sorted by id, with the exact eligible-id snapshot stored per rip.
  `POST /reveal/rotate` reveals the old seed so anyone can recompute past
  draws. This proves the draw wasn't re-rolled after commitment. It does
  **not** by itself prove the pool was honest before commitment (good cards
  quietly removed) — that needs inventory audits or a pre-committed pool
  list before real money is involved.
- **Stale FMV = held, not guessed.** Buyback and auto-sell refuse to price
  off an FMV quote older than `FMV_MAX_AGE_HOURS` (default 24h) and report
  the skip. Note the business risk plainly: at 100% of FMV buyback
  (`BUYBACK_BPS=10000`), whoever controls the FMV number controls payouts,
  and the house needs pack prices that survive the pool's true expected
  value plus fees, shipping, fraud, and chargebacks.
- **Withdrawals fail closed.** `WITHDRAWALS_ENABLED=false` by default.
  First withdrawal or anything over `KYC_THRESHOLD_CENTS` requires verified
  KYC. A withdrawal places a ledger hold and waits for admin review;
  approving it sends **nothing** — there is no payout rail wired in, on
  purpose. Rejecting refunds the hold exactly once.
- **No real deposit endpoint.** Only `POST /cash/deposit/demo`, and only
  when `DEMO_MODE=true`. Demo credit is play money.
- **Admin is closed by default.** Admin routes need a configured
  `ADMIN_TOKEN` (`X-Admin-Token` header) or an `is_admin` user. With neither
  set, they refuse everyone.
- **Secrets from env only** (`.env.example`); outside demo mode the app
  refuses to start without a ≥32-char `JWT_SECRET`.
- **Shipping stops the clock.** Requesting shipping moves a card out of
  `vaulted`, so the 3-day auto-sell never sells a card the owner asked to
  have shipped. Shipping addresses are stored as JSON — encrypt at rest
  before production.

## Run the local demo

```bash
cd cardrips
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export DEMO_MODE=true
export ADMIN_TOKEN=pick-a-long-random-token
python scripts/seed_demo.py        # $25 demo pack, 10 sample cards, demo user, $100 demo credit
uvicorn app.main:app --reload --port 8000
```

Open http://localhost:8000/docs. Demo login: `demo@cardrips.local` /
`demo-password-change-me`. Flow: `GET /packs` → `GET /reveal/commitment` →
`POST /reveal/rip` → `GET /vault` → `POST /vault/{id}/sell-back` (or
`/ship`) → `GET /cash/balance`.

Postgres instead of SQLite: set
`DATABASE_URL=postgresql+psycopg://user:password@host:5432/cardrips`.
Redis is not required by this skeleton — nothing here needs a queue yet;
add it when the auto-sell/email jobs outgrow a scheduler.

Auto-sell job (cron/scheduler, one instance at a time):

```bash
python -m app.tasks.vault_autosell --once
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

Covers the full rip → sell-back flow, replay protection on every money
move, provably-fair verification after seed rotation, sold-out /
insufficient-balance charging nothing, vault auto-sell, stale-FMV holds,
KYC-gated withdrawal hold + refund, admin lockout, and shipping stopping
the auto-sell. 6 tests, all passing at handoff.

## Not built yet (deliberately, in the order they'd be needed)

1. Alembic migrations (demo uses `create_all`) + a real FMV feed with
   source reconciliation.
2. A real KYC provider (signed webhooks only — the admin KYC endpoint is a
   stand-in and must not drive production status by hand).
3. Real deposits/payouts (Stripe/PayPal webhooks with signature checks,
   provider-side reconciliation, exact-amount approval before any send).
   Verification and sending stay separate steps.
4. Legal/licensing review for randomized packs + cash buyback, age gating,
   geo restrictions, tax reporting, and a funded buyback reserve — a ledger
   credit is a liability, not money in the bank.
