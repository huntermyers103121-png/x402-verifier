"""Idempotent demo seed: one $25 pack, 10 sample cards, one demo user with
$100 of DEMO credit. Safe to re-run. Run with DEMO_MODE=true.

    DEMO_MODE=true python scripts/seed_demo.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy import select  # noqa: E402

from app.database import SessionLocal, init_db  # noqa: E402
from app.models.pack import Pack  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services import inventory as inventory_svc  # noqa: E402
from app.services import kyc as kyc_svc  # noqa: E402
from app.services import ledger as ledger_svc  # noqa: E402
from app.services.auth import hash_password  # noqa: E402

SAMPLE_CARDS = [
    ("Sample Rookie A", "2024 Sample Set", "PSA 10", 12_000),
    ("Sample Rookie B", "2024 Sample Set", "PSA 9", 6_500),
    ("Sample Veteran C", "2023 Sample Set", "PSA 10", 4_200),
    ("Sample Veteran D", "2023 Sample Set", "PSA 9", 2_800),
    ("Sample Prospect E", "2025 Sample Set", "PSA 10", 1_900),
    ("Sample Prospect F", "2025 Sample Set", "PSA 9", 1_200),
    ("Sample Base G", "2024 Sample Set", "PSA 8", 700),
    ("Sample Base H", "2024 Sample Set", "PSA 8", 500),
    ("Sample Base I", "2022 Sample Set", "PSA 7", 350),
    ("Sample Base J", "2022 Sample Set", "PSA 7", 250),
]


def main() -> None:
    init_db()
    db = SessionLocal()
    pack = db.scalar(select(Pack).where(Pack.name == "Demo Pack"))
    if pack is None:
        pack = Pack(name="Demo Pack", price_cents=2_500, active=True)
        db.add(pack)
        db.flush()
        for i, (name, set_name, grade, fmv) in enumerate(SAMPLE_CARDS):
            inventory_svc.add_inventory(
                db, pack_id=pack.id, card_name=name, set_name=set_name, grade=grade,
                cert_number=f"DEMO-CERT-{i:04d}", fmv_cents=fmv, fmv_source="demo-seed",
            )
    user = db.scalar(select(User).where(User.email == "demo@cardrips.local"))
    if user is None:
        user = User(email="demo@cardrips.local",
                    password_hash=hash_password("demo-password-change-me"))
        db.add(user)
        db.flush()
        kyc_svc.get_or_create(db, user.id)
    ledger_svc.post(
        db, user_id=user.id, kind="demo_deposit", amount_cents=10_000,
        idempotency_key=f"demo-deposit:{user.id}:seed-v1",
    )
    db.commit()
    print(f"pack_id={pack.id}")
    print("demo user: demo@cardrips.local / demo-password-change-me")
    print(f"demo balance_cents={ledger_svc.balance_cents(db, user.id)} (play money)")
    db.close()


if __name__ == "__main__":
    main()
