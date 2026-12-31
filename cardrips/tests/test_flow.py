"""End-to-end flow tests against a throwaway SQLite DB in demo mode."""
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

os.environ["DEMO_MODE"] = "true"
os.environ["ADMIN_TOKEN"] = "test-admin-token"
_tmp = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

from app.database import SessionLocal, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.card import Card  # noqa: E402
from app.models.ownership import Ownership  # noqa: E402
from app.services.reveal import seed_hash, verify_draw  # noqa: E402

init_db()
client = TestClient(app)
ADMIN = {"X-Admin-Token": "test-admin-token"}


def _user(email="a@example.com"):
    r = client.post("/auth/register", json={"email": email, "password": "long-password-1"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user_id"]


def _pack_with_cards(price=2500, fmvs=(12000, 500, 300)):
    r = client.post("/admin/packs", json={"name": "P", "price_cents": price}, headers=ADMIN)
    pack_id = r.json()["id"]
    for i, fmv in enumerate(fmvs):
        r = client.post("/admin/inventory", headers=ADMIN, json={
            "pack_id": pack_id, "card_name": f"Card {i}", "grade": "PSA 10",
            "cert_number": f"CERT-{pack_id[:8]}-{i}", "fmv_cents": fmv,
            "fmv_source": "test",
        })
        assert r.status_code == 200, r.text
    return pack_id


def test_full_flow_rip_sellback_and_replays():
    headers, _uid = _user()
    pack_id = _pack_with_cards()
    r = client.post("/cash/deposit/demo", headers=headers,
                    json={"amount_cents": 10000, "idempotency_key": "dep-00000001"})
    assert r.json()["balance_after_cents"] == 10000
    # replayed deposit does not double-credit
    r = client.post("/cash/deposit/demo", headers=headers,
                    json={"amount_cents": 10000, "idempotency_key": "dep-00000001"})
    assert r.json() == {"balance_after_cents": 10000, "replayed": True,
                        "note": "Demo credit only -- no real money was deposited."}

    commitment = client.get("/reveal/commitment", headers=headers).json()
    r = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "my-seed", "idempotency_key": "rip-00000001"})
    assert r.status_code == 200, r.text
    rip = r.json()
    assert rip["server_seed_hash"] == commitment["server_seed_hash"]
    assert rip["balance_after_cents"] == 7500
    assert rip["eligible_count"] == 3

    # replayed rip: same card, no second debit
    r2 = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "my-seed", "idempotency_key": "rip-00000001"})
    assert r2.json()["replayed"] is True
    assert r2.json()["ownership_id"] == rip["ownership_id"]
    assert client.get("/cash/balance", headers=headers).json()["balance_cents"] == 7500

    # sell back at 100% FMV, twice: credited once
    expected = 7500 + rip["card"]["fmv_cents"]
    r = client.post(f"/vault/{rip['ownership_id']}/sell-back", headers=headers)
    assert r.json()["balance_after_cents"] == expected
    r = client.post(f"/vault/{rip['ownership_id']}/sell-back", headers=headers)
    assert r.json()["replayed"] is True
    assert client.get("/cash/balance", headers=headers).json()["balance_cents"] == expected


def test_provably_fair_verification_after_rotation():
    headers, _uid = _user("b@example.com")
    pack_id = _pack_with_cards()
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 10000, "idempotency_key": "dep-b-000001"})
    rip = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "seed-b", "idempotency_key": "rip-b-000001"}).json()
    rotated = client.post("/reveal/rotate", headers=headers).json()
    assert seed_hash(rotated["revealed_server_seed"]) == rip["server_seed_hash"]

    db = SessionLocal()
    from app.models.inventory import RevealRecord
    record = db.get(RevealRecord, rip["reveal_id"])
    eligible = json.loads(record.eligible_ids_json)
    assert verify_draw(rotated["revealed_server_seed"], "seed-b", rip["nonce"],
                       pack_id, eligible, record.inventory_item_id)
    db.close()


def test_sold_out_and_insufficient_balance_charge_nothing():
    headers, _uid = _user("c@example.com")
    pack_id = _pack_with_cards(fmvs=(100,))
    r = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-c-000001"})
    assert r.status_code == 402  # no balance yet
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 2500, "idempotency_key": "dep-c-000001"})
    assert client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-c-000002"}
    ).status_code == 200
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 2500, "idempotency_key": "dep-c-000002"})
    r = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-c-000003"})
    assert r.status_code == 409  # sold out
    assert client.get("/cash/balance", headers=headers).json()["balance_cents"] == 2500


def test_vault_autosell_and_stale_fmv_skip():
    headers, _uid = _user("d@example.com")
    pack_id = _pack_with_cards(fmvs=(4000, 6000))
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 10000, "idempotency_key": "dep-d-000001"})
    rip = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-d-000001"}).json()

    db = SessionLocal()
    ownership = db.get(Ownership, rip["ownership_id"])
    ownership.vault_expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db.commit()
    db.close()

    result = client.post("/admin/vault/run-autosell", headers=ADMIN).json()
    assert any(s["ownership_id"] == rip["ownership_id"] for s in result["sold"])
    balance = client.get("/cash/balance", headers=headers).json()["balance_cents"]
    assert balance == 7500 + rip["card"]["fmv_cents"]
    # second run sells nothing twice
    result = client.post("/admin/vault/run-autosell", headers=ADMIN).json()
    assert not any(s["ownership_id"] == rip["ownership_id"] for s in result["sold"])

    # stale FMV: sell-back is held, not priced blind
    rip2 = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-d-000002"}).json()
    db = SessionLocal()
    card = db.get(Card, rip2["card"]["id"])
    card.fmv_updated_at = datetime.now(timezone.utc) - timedelta(days=7)
    db.commit()
    db.close()
    r = client.post(f"/vault/{rip2['ownership_id']}/sell-back", headers=headers)
    assert r.status_code == 409 and "stale" in r.json()["detail"]


def test_kyc_gated_withdrawal_hold_and_refund():
    headers, uid = _user("e@example.com")
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 20000, "idempotency_key": "dep-e-000001"})
    # first withdrawal without KYC -> refused, no hold
    r = client.post("/cash/withdrawals", headers=headers, json={
        "amount_cents": 5000, "destination_label": "bank", "idempotency_key": "wd-e-0000001"})
    assert r.status_code == 403
    assert client.get("/cash/balance", headers=headers).json()["balance_cents"] == 20000

    client.put(f"/admin/users/{uid}/kyc", headers=ADMIN,
               json={"status": "verified", "provider": "test", "provider_ref": "ref-1"})
    r = client.post("/cash/withdrawals", headers=headers, json={
        "amount_cents": 5000, "destination_label": "bank", "idempotency_key": "wd-e-0000001"})
    assert r.status_code == 200, r.text
    wd = r.json()
    assert wd["status"] == "pending_review" and wd["balance_after_cents"] == 15000
    # replay: no second hold
    r = client.post("/cash/withdrawals", headers=headers, json={
        "amount_cents": 5000, "destination_label": "bank", "idempotency_key": "wd-e-0000001"})
    assert r.json()["balance_after_cents"] == 15000
    # reject -> refunded exactly once
    r = client.post(f"/admin/withdrawals/{wd['id']}/reject", headers=ADMIN)
    assert r.json()["balance_after_cents"] == 20000
    r = client.post(f"/admin/withdrawals/{wd['id']}/reject", headers=ADMIN)
    assert r.status_code == 409


def test_admin_closed_without_token_and_shipping_stops_autosell():
    assert client.post("/admin/packs", json={"name": "X", "price_cents": 100}).status_code == 403
    headers, _uid = _user("f@example.com")
    pack_id = _pack_with_cards(fmvs=(3000,))
    client.post("/cash/deposit/demo", headers=headers,
                json={"amount_cents": 10000, "idempotency_key": "dep-f-000001"})
    rip = client.post("/reveal/rip", headers=headers, json={
        "pack_id": pack_id, "client_seed": "", "idempotency_key": "rip-f-000001"}).json()
    r = client.post(f"/vault/{rip['ownership_id']}/ship", headers=headers, json={
        "full_name": "Test User", "address_line1": "1 Main St", "city": "Sulphur",
        "state": "LA", "postal_code": "70663"})
    assert r.json()["status"] == "shipping_requested"
    db = SessionLocal()
    ownership = db.get(Ownership, rip["ownership_id"])
    ownership.vault_expires_at = datetime.now(timezone.utc) - timedelta(days=1)
    db.commit()
    db.close()
    result = client.post("/admin/vault/run-autosell", headers=ADMIN).json()
    assert not any(s["ownership_id"] == rip["ownership_id"] for s in result["sold"])
