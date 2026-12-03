"""GreyNoise Community API (free key): is this IP mass-scanning the internet, or a known-benign service (RIOT)?
Docs: https://docs.greynoise.io/  Only used when the URL's host is a bare IP address."""
import httpx
from ..config import GREYNOISE_API_KEY

API = "https://api.greynoise.io/v3/community"


def lookup(ip: str) -> dict:
    base = {"source": "greynoise"}
    if not GREYNOISE_API_KEY:
        return {**base, "status": "disabled", "note": "GREYNOISE_API_KEY is not set (a free community key works)."}
    try:
        r = httpx.get(f"{API}/{ip}", headers={"key": GREYNOISE_API_KEY, "Accept": "application/json"}, timeout=20)
        if r.status_code == 404:
            return {**base, "status": "not_observed", "note": "Not seen scanning the internet and not in the RIOT benign-services list."}
        if r.status_code == 429:
            return {**base, "status": "rate_limited", "note": "GreyNoise community rate limit reached."}
        if r.status_code in (401, 403):
            return {**base, "status": "error", "note": "GreyNoise rejected the API key."}
        r.raise_for_status()
        d = r.json()
        return {**base, "status": "observed", "noise": bool(d.get("noise")), "riot": bool(d.get("riot")),
                "classification": d.get("classification"), "name": d.get("name"),
                "last_seen": d.get("last_seen"), "link": d.get("link")}
    except Exception as e:
        return {**base, "status": "error", "note": f"{type(e).__name__}: {e}"[:200]}
