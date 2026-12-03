"""Copy the database to ./backups with a timestamp (keeps the newest 14).
    python -m app.backup"""
import sqlite3
from datetime import datetime
from pathlib import Path
from .config import BACKUP_DIR, DB_PATH


def main(keep=14):
    d = Path(BACKUP_DIR)
    d.mkdir(parents=True, exist_ok=True)
    dest = d / f"urlintel-{datetime.now():%Y%m%d-%H%M}.db"
    src, dst = sqlite3.connect(DB_PATH), sqlite3.connect(dest)
    src.backup(dst)  # safe even while the app is running
    src.close()
    dst.close()
    for old in sorted(d.glob("urlintel-*.db"))[:-keep]:
        old.unlink()
    print("Backup written:", dest)


if __name__ == "__main__":
    main()
