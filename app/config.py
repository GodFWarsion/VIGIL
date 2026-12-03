import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_env():
    """Tiny .env reader so we need no extra library."""
    f = ROOT / ".env"
    if not f.exists():
        return
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env()


def _bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


DB_PATH = os.getenv("DB_PATH", str(ROOT / "data" / "urlintel.db"))
BACKUP_DIR = os.getenv("BACKUP_DIR", str(ROOT / "backups"))
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
API_KEYS = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
CREDIT_NAME = os.getenv("CREDIT_NAME", "Pratyush Nair").strip()
VT_REQUESTS_PER_MINUTE = int(os.getenv("VT_REQUESTS_PER_MINUTE", "4"))
VT_SUBMIT_UNKNOWN = _bool("VT_SUBMIT_UNKNOWN", False)
STALE_HOURS = int(os.getenv("STALE_HOURS", "24"))
