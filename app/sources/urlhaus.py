"""URLhaus (abuse.ch): is this URL / its host known as malware distribution?
Docs: https://urlhaus-api.abuse.ch/  (verify field names there if something changes).
We deliberately keep NO file hashes or download links: URLs/indicators only."""
import httpx
from ..config import ABUSECH_AUTH_KEY

API = "https://urlhaus-api.abuse.ch/v1"


def _post(path, data):
    r = httpx.post(f"{API}/{path}/", data=data, headers={"Auth-Key": ABUSECH_AUTH_KEY}, timeout=20)
    r.raise_for_status()
    return r.json()


def lookup(p: dict) -> dict:
    base = {"source": "urlhaus"}
    if not ABUSECH_AUTH_KEY:
        return {**base, "status": "disabled", "note": "ABUSECH_AUTH_KEY is not set."}
    try:
        d = {}
        for v in p["variants"]:
            d = _post("url", {"url": v})
            if d.get("query_status") == "ok":
                break
        out = dict(base)
        qs = d.get("query_status")
        if qs == "ok":
            payloads = d.get("payloads") or []
            out.update(
                status="listed", url_status=d.get("url_status"), threat=d.get("threat"),
                date_added=d.get("date_added"), last_online=d.get("last_online"),
                tags=d.get("tags") or [], blacklists=d.get("blacklists") or {},
                payload_count=len(payloads),
                payload_families=sorted({x.get("signature") for x in payloads if x.get("signature")}),
                payload_types=sorted({x.get("file_type") for x in payloads if x.get("file_type")}),
                reference=d.get("urlhaus_reference"),
            )
        elif qs in ("no_results", "no_result"):
            out["status"] = "not_listed"
        else:
            return {**base, "status": "error", "note": f"URLhaus said: {qs}"}
        # Host-level view: does URLhaus know OTHER bad URLs on this host?
        h = _post("host", {"host": p["host"]})
        if h.get("query_status") == "ok":
            urls = h.get("urls") or []
            out["host"] = {
                "url_count": int(h.get("url_count") or len(urls)),
                "online_urls": sum(1 for x in urls if x.get("url_status") == "online"),
                "blacklists": h.get("blacklists") or {},
                "first_seen": h.get("firstseen"),
                "reference": h.get("urlhaus_reference"),
            }
        else:
            out["host"] = {"url_count": 0, "online_urls": 0, "blacklists": {}}
        return out
    except httpx.HTTPStatusError as e:
        if e.response.status_code in (401, 403):
            return {**base, "status": "error", "note": "abuse.ch rejected the Auth-Key."}
        return {**base, "status": "error", "note": f"HTTP {e.response.status_code}"}
    except Exception as e:
        return {**base, "status": "error", "note": f"{type(e).__name__}: {e}"[:200]}
