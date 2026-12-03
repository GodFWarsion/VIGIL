"""AbuseIPDB (free key, 1,000 checks/day): how often has this IP been reported for abuse?
Docs: https://docs.abuseipdb.com/  Only used when the URL's host is a bare IP address.
We keep the score, report counts and report categories. ISP/country/usage-type are left out on purpose."""
from collections import Counter
import httpx
from ..config import ABUSEIPDB_API_KEY

API = "https://api.abuseipdb.com/api/v2/check"
CATS = {1: "DNS compromise", 2: "DNS poisoning", 3: "Fraud orders", 4: "DDoS", 5: "FTP brute-force", 6: "Ping of death",
        7: "Phishing", 8: "Fraud VoIP", 9: "Open proxy", 10: "Web spam", 11: "Email spam", 12: "Blog spam",
        13: "VPN IP", 14: "Port scan", 15: "Hacking", 16: "SQL injection", 17: "Spoofing", 18: "Brute-force",
        19: "Bad web bot", 20: "Exploited host", 21: "Web app attack", 22: "SSH", 23: "IoT targeted"}


def lookup(ip: str) -> dict:
    base = {"source": "abuseipdb"}
    if not ABUSEIPDB_API_KEY:
        return {**base, "status": "disabled", "note": "ABUSEIPDB_API_KEY is not set (a free key works)."}
    try:
        r = httpx.get(API, params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"},
                      headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}, timeout=20)
        if r.status_code == 429:
            return {**base, "status": "rate_limited", "note": "AbuseIPDB daily limit reached."}
        if r.status_code in (401, 403):
            return {**base, "status": "error", "note": "AbuseIPDB rejected the API key."}
        if r.status_code == 422:
            return {**base, "status": "error", "note": "AbuseIPDB could not check this IP."}
        r.raise_for_status()
        d = r.json().get("data") or {}
        cats = Counter()
        for rep in d.get("reports") or []:
            for c in rep.get("categories") or []:
                cats[CATS.get(c, f"category {c}")] += 1
        return {**base, "status": "found", "confidence": d.get("abuseConfidenceScore") or 0,
                "total_reports": d.get("totalReports") or 0, "distinct_users": d.get("numDistinctUsers") or 0,
                "last_reported": d.get("lastReportedAt"), "whitelisted": bool(d.get("isWhitelisted")),
                "tor": bool(d.get("isTor")), "top_categories": [f"{k} ({v})" for k, v in cats.most_common(6)],
                "link": f"https://www.abuseipdb.com/check/{ip}"}
    except Exception as e:
        return {**base, "status": "error", "note": f"{type(e).__name__}: {e}"[:200]}
