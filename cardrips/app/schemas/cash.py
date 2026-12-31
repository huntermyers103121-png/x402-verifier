from pydantic import BaseModel, Field


class BalanceOut(BaseModel):
    balance_cents: int
    kyc_status: str
    withdrawals_enabled: bool
    demo_mode: bool


class LedgerEntryOut(BaseModel):
    id: str
    kind: str
    amount_cents: int
    balance_after_cents: int
    ref_type: str
    ref_id: str
    created_at: str


class DemoDepositIn(BaseModel):
    amount_cents: int = Field(gt=0, le=1_000_000)
    idempotency_key: str = Field(min_length=8, max_length=200)


class WithdrawIn(BaseModel):
    amount_cents: int = Field(gt=0)
    destination_label: str = Field(default="", max_length=200)
    idempotency_key: str = Field(min_length=8, max_length=200)


class WithdrawalOut(BaseModel):
    id: str
    amount_cents: int
    status: str
    balance_after_cents: int
    note: str


class SellBackOut(BaseModel):
    ownership_id: str
    buyback_cents: int
    balance_after_cents: int
    replayed: bool = False
