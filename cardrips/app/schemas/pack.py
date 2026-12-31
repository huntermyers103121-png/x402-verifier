from pydantic import BaseModel, Field


class PackOut(BaseModel):
    id: str
    name: str
    price_cents: int
    available_count: int


class PackCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    price_cents: int = Field(gt=0)


class InventoryCreateIn(BaseModel):
    pack_id: str
    card_name: str = Field(min_length=1, max_length=300)
    set_name: str = ""
    grade: str = ""
    cert_number: str | None = None
    fmv_cents: int = Field(ge=0)
    fmv_source: str = "manual-admin"


class FmvUpdateIn(BaseModel):
    fmv_cents: int = Field(ge=0)
    fmv_source: str = Field(min_length=1, max_length=200)
