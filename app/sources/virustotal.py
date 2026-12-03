"""VirusTotal: what do ~70 security vendors say about this URL?
Metadata only. The free tier is ~4 requests/minute, so we rate-limit ourselves."""
import base64
import collections
import threading
import time
from datetime import datetime, timezone
import httpx
from ..config import VT_API_KEY, VT_REQUESTS_PER_MINUTE, VT_SUBMIT_UNKNOWN

BASE = "https://www.virustotal.com/api/v3"
_calls = collections.deque()
_lock = threading.Lock()


def _slot() -> bool:
    """True if we may call VT right now without breaking the per-minute limit."""
    with _lock:
        now = time.time()
        while _calls and now - _calls[0] > 60:
            _calls.popleft()
        if len(_calls) >= VT_REQUESTS_PER_MINUTE:
            return False
        _calls.append(now)
        return True


def url_id(u: str) -> str:
    return base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds") if ts else None


def _summarize(obj: dict) -> dict:
    data = obj.get("data") or {}
    a = data.get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    results = a.get("last_analysis_results") or {}
    flagged = sorted(
        ({"engine": n, "category": r.get("category"), "result": r.get("result")}
         for n, r in results.items() if r.get("category") in ("malicious", "suspicious")),
        key=lambda x: (x["category"] != "malicious", x["engine"].lower()))
    phish = sum(1 for r in results.values() if "phish" in (r.get("result") or "").lower())
    cats = a.get("categories") or {}
    return {
        "stats": {k: stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")},
        "total_engines": sum(stats.values()) if stats else 0,
        "flagged_engines": flagged[:60],
        "phishing_engines": phish,
        "reputation": a.get("reputation"),
        "vendor_categories": dict(sorted(cats.items())[:40]),   # how other vendors classify it
        "tags": a.get("tags") or [],
        "threat_names": a.get("threat_names") or [],
        "votes": a.get("total_votes") or {},
        "times_submitted": a.get("times_submitted"),
        "first_submission": _iso(a.get("first_submission_date")),
        "last_analysis": _iso(a.get("last_analysis_date")),
        "final_url": a.get("last_final_url"),
        "http_status": a.get("last_http_response_code"),
        "link": f"https://www.virustotal.com/gui/url/{data['id']}" if data.get("id") else None,
    }


def _limited():
    return {"source": "virustotal", "status": "rate_limited",
            "note": "VirusTotal free-tier limit reached; try again in a minute."}


def _submit(url, headers):
    """Opt-in (VT_SUBMIT_UNKNOWN): ask VT to analyse a URL it has never seen."""
    if not _slot():
        return _limited()
    r = httpx.post(f"{BASE}/urls", headers=headers, data={"url": url}, timeout=25)
    r.raise_for_status()
    aid = r.json()["data"]["id"]
    for _ in range(3):
        time.sleep(15)
        if not _slot():
            break
        a = httpx.get(f"{BASE}/analyses/{aid}", headers=headers, timeout=25).json()
        if ((a.get("data") or {}).get("attributes") or {}).get("status") == "completed":
            if _slot():
                r2 = httpx.get(f"{BASE}/urls/{url_id(url)}", headers=headers, timeout=25)
                if r2.status_code == 200:
                    return {"source": "virustotal", "status": "found", "submitted": True, **_summarize(r2.json())}
            break
    return {"source": "virustotal", "status": "pending",
            "note": "Submitted to VirusTotal; analysis not finished. Rescan in a minute."}


def lookup(variants: list) -> dict:
    base = {"source": "virustotal"}
    if not VT_API_KEY:
        return {**base, "status": "disabled", "note": "VT_API_KEY is not set."}
    headers = {"x-apikey": VT_API_KEY}
    try:
        for v in variants[:2]:  # each try costs quota, so only two
            if not _slot():
                return _limited()
            r = httpx.get(f"{BASE}/urls/{url_id(v)}", headers=headers, timeout=25)
            if r.status_code == 404:
                continue
            if r.status_code == 429:
                return _limited()
            if r.status_code in (401, 403):
                return {**base, "status": "error", "note": "VirusTotal rejected the API key."}
            r.raise_for_status()
            return {**base, "status": "found", **_summarize(r.json())}
        if VT_SUBMIT_UNKNOWN:
            return _submit(variants[0], headers)
        return {**base, "status": "not_found", "note": "VirusTotal has no record of this URL."}
    except Exception as e:
        return {**base, "status": "error", "note": f"{type(e).__name__}: {e}"[:200]}
