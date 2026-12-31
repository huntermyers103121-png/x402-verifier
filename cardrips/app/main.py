from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from .api import admin, auth, cash, packs, reveal, vault
from .config import settings
from .database import init_db
from .demo_page import DEMO_HTML

settings.validate()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CardRips",
    description="Skeleton only: holds no real cards and moves no real money. "
                "Demo credits are play money; withdrawals place holds and send nothing.",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(packs.router)
app.include_router(reveal.router)
app.include_router(vault.router)
app.include_router(cash.router)
app.include_router(admin.router)


@app.get("/health")
def health():
    return {"status": "ok", "demo_mode": settings.demo_mode,
            "withdrawals_enabled": settings.withdrawals_enabled,
            "real_money_moved": 0}


@app.get("/", response_class=HTMLResponse)
def root():
    return DEMO_HTML
