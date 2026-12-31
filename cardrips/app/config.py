"""Configuration. Fail-closed defaults: demo off, withdrawals off, no admin token.

Secrets come from the environment only -- never hard-code them here and
never paste them into chat. Money is integer cents everywhere.
"""
import os
from dataclasses import dataclass


def _bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    v = os.getenv(name)
    return int(v) if v not in (None, "") else default


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./cardrips.db")
    demo_mode: bool = _bool("DEMO_MODE", False)
    jwt_secret: str = os.getenv("JWT_SECRET", "")
    jwt_expire_hours: int = _int("JWT_EXPIRE_HOURS", 24)
    admin_token: str = os.getenv("ADMIN_TOKEN", "")
    # Business rules (all tunable; defaults match the spec that was handed over)
    vault_days: int = _int("VAULT_DAYS", 3)
    buyback_bps: int = _int("BUYBACK_BPS", 10_000)  # 10000 = 100% of FMV
    kyc_threshold_cents: int = _int("KYC_THRESHOLD_CENTS", 10_000)  # $100
    fmv_max_age_hours: int = _int("FMV_MAX_AGE_HOURS", 24)
    withdrawals_enabled: bool = _bool("WITHDRAWALS_ENABLED", False)

    def validate(self) -> None:
        if not self.demo_mode and len(self.jwt_secret) < 32:
            raise RuntimeError(
                "JWT_SECRET must be set (>=32 chars) outside DEMO_MODE. "
                "Set it in the host's secret storage, not in code or chat."
            )
        if not (0 < self.buyback_bps <= 10_000):
            raise RuntimeError("BUYBACK_BPS must be in 1..10000")


settings = Settings()
