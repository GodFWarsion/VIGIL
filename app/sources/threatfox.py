"""ThreatFox (abuse.ch): is this URL / domain / ip:port a known IOC (C2, payload delivery...)?
Docs: https://threatfox.abuse.ch/api/  (verify field names there if something changes)."""
import httpx
from ..config import ABUSECH_AUTH_KEY

API = "https://threatfox-api.abuse.ch/api/v1/"


def _search(term):
    r = httpx.post(API, json={"query": "search_ioc", "search_term": term},
                   headers={"Auth-Key": ABUSECH_AUTH_KEY}, timeout=20)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") == "ok":
        return d.get("data") or []
    if d.get("query_status") in ("no_result", "no_results"):
        return []
    raise RuntimeError(f"ThreatFox said: {d.get('query_status')} {d.get('data')}")


def lookup(p: dict) -> dict:
    base = {"source": "threatfox"}
    if not ABUSECH_AUTH_KEY:
        return {**base, "status": "disabled", "note": "ABUSECH_AUTH_KEY is not set."}
    terms = [("url", v) for v in p["variants"][:2]] + [("host", p["host"])]
    if p["is_ip"]:
        terms.append(("ip:port", f'{p["host"]}:{p["port"]}'))
    try:
        seen, matches = set(), []
        for kind, term in terms:
            for it in _search(term):
                if it.get("id") in seen:
                    continue
                seen.add(it.get("id"))
                matches.append({
                    "matched_on": kind, "ioc": it.get("ioc"), "ioc_type": it.get("ioc_type"),
                    "threat_type": it.get("threat_type"), "threat_desc": it.get("threat_type_desc"),
                    "malware": it.get("malware_printable"), "malware_alias": it.get("malware_alias"),
                    "confidence": it.get("confidence_level"),
                    "first_seen": it.get("first_seen"), "last_seen": it.get("last_seen"),
                    "tags": it.get("tags") or [],
                    "link": f"https://threatfox.abuse.ch/ioc/{it.get('id')}/",
                })
        return {**base, "status": "listed" if matches else "not_listed", "matches": matches[:25],
                "total_matches": len(matches)}
    except httpx.HTTPStatusError as e:
        if e.response.status_code in (401, 403):
            return {**base, "status": "error", "note": "abuse.ch rejected the Auth-Key."}
        return {**base, "status": "error", "note": f"HTTP {e.response.status_code}"}
    except Exception as e:
        return {**base, "status": "error", "note": f"{type(e).__name__}: {e}"[:200]}
