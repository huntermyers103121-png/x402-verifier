from pydantic import BaseModel, Field


class RipIn(BaseModel):
    pack_id: str
    client_seed: str = Field(default="", max_length=200)
    idempotency_key: str = Field(min_length=8, max_length=200)


class CardOut(BaseModel):
    id: str
    name: str
    set_name: str
    grade: str
    cert_number: str | None
    fmv_cents: int
    fmv_source: str


class RipOut(BaseModel):
    reveal_id: str
    ownership_id: str
    card: CardOut
    price_cents: int
    balance_after_cents: int
    vault_expires_at: str
    server_seed_hash: str
    client_seed: str
    nonce: int
    selected_index: int
    eligible_count: int
    replayed: bool = False


class SeedCommitmentOut(BaseModel):
    server_seed_hash: str
    client_seed: str
    next_nonce: int


class SeedRotateOut(BaseModel):
    revealed_server_seed: str
    revealed_server_seed_hash: str
    new_server_seed_hash: str


class VaultItemOut(BaseModel):
    ownership_id: str
    card: CardOut
    status: str
    acquired_at: str
    vault_expires_at: str
    buyback_cents: int | None


class ShipIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=200)
    address_line1: str = Field(min_length=1, max_length=300)
    address_line2: str = ""
    city: str = Field(min_length=1, max_length=100)
    state: str = Field(min_length=1, max_length=50)
    postal_code: str = Field(min_length=1, max_length=20)
    country: str = Field(default="US", max_length=2)
