"""Re-check stored URLs and print what changed. Handy for a daily scheduled task:
    python -m app.rescan --hours 24 --limit 50"""
import argparse
from .db import init_db
from . import service

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=24, help="rescan URLs not checked in this many hours")
    ap.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()
    init_db()
    out = service.rescan_due(a.hours, a.limit)
    print(f"Rescanned {out['rescanned']} URL(s); {len(out['changed'])} changed.")
    for c in out["changed"]:
        print(" *", c["url"], "->", c["label"], "|", "; ".join(c["changes"]))
