"""Background job: auto-sell expired vault items.

Run once (cron / scheduler):   python -m app.tasks.vault_autosell --once
Run as a loop (demo only):     python -m app.tasks.vault_autosell --interval 3600

In production run --once from a real scheduler with alerting on the
"skipped" list (stale FMV means a human needs to refresh prices), and make
sure only one instance runs at a time. The buyback credit itself is
idempotent per ownership row, so an accidental double-run cannot double-pay.
"""
import argparse
import json
import time

from ..database import SessionLocal, init_db
from ..services import vault as vault_svc


def run_once() -> dict:
    init_db()
    db = SessionLocal()
    try:
        return vault_svc.run_autosell(db)
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=int, default=0, help="seconds between runs (loop mode)")
    args = parser.parse_args()
    while True:
        print(json.dumps(run_once()), flush=True)
        if args.once or args.interval <= 0:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
