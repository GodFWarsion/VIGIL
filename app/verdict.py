"""The 'brain': merges what every source said into ONE verdict, with reasons.
Everything here is plain rules. Edit the numbers as you learn what is noisy.

label     : malicious | suspicious | low_risk | no_detections | benign | unknown | possible_false_positive
category  : c2 | payload_delivery | phishing | malware_other | abusive_ip | none
"""

# Big shared platforms / CDNs: a bad URL here is usually abuse of a legit service.
SHARED = (
    "github.io", "githubusercontent.com", "amazonaws.com", "cloudfront.net", "azureedge.net",
    "blob.core.windows.net", "googleusercontent.com", "googleapis.com", "drive.google.com",
    "docs.google.com", "dropbox.com", "dropboxusercontent.com", "pages.dev", "workers.dev",
    "r2.dev", "vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "web.app",
    "firebaseapp.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me",
    "mediafire.com", "mega.nz", "1drv.ms", "sharepoint.com", "cloudflare.com",
    "cloudflare-ipfs.com", "ipfs.io", "gitlab.io", "sourceforge.net",
)
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "goo.gl", "ow.ly", "shorturl.at")


def _match(host, suffixes):
    return any(host == s or host.endswith("." + s) for s in suffixes)


def _listed_blacklists(*dicts):
    names = set()
    for d in dicts:
        for k, v in (d or {}).items():
            if v and str(v).lower() not in ("not listed", "none", ""):
                names.add(k)
    return sorted(names)


def decide(src, host, host_is_ip=False, has_userinfo=False):
    uh, tf, vt, gn, ab = (src.get(k) or {} for k in ("urlhaus", "threatfox", "virustotal", "greynoise", "abuseipdb"))
    reasons, flags = [], []
    category, score = "none", 0

    shared = _match(host, SHARED)
    if shared:
        flags.append("cdn_shared_host")
    if _match(host, SHORTENERS):
        flags.append("url_shortener")
    if host_is_ip:
        flags.append("ip_literal_host")
    if has_userinfo:
        flags.append("userinfo_in_url")

    # ---------- abuse.ch ----------
    matches = tf.get("matches") or []
    c2 = [m for m in matches if m.get("threat_type") == "botnet_cc"]
    delivery = [m for m in matches if m.get("threat_type") == "payload_delivery"]
    uh_listed = uh.get("status") == "listed"
    abusech_hit = bool(matches) or uh_listed

    if c2:
        best = max((m.get("confidence") or 0) for m in c2)
        category, score = "c2", (90 if best >= 75 else 75)
        fam = ", ".join(sorted({m["malware"] for m in c2 if m.get("malware")}))
        reasons.append(f"ThreatFox lists it as botnet C2 (confidence {best}%)" + (f"; family: {fam}" if fam else ""))
    elif delivery or uh_listed:
        category, score = "payload_delivery", 80
        who = [n for n, ok in (("ThreatFox", bool(delivery)), ("URLhaus", uh_listed)) if ok]
        reasons.append("Listed as malware delivery by " + " and ".join(who))
        fam = sorted({m["malware"] for m in delivery if m.get("malware")} | set(uh.get("payload_families") or []))
        if fam:
            reasons.append("Malware families seen: " + ", ".join(fam))
    elif matches:
        category, score = "malware_other", 65
        reasons.append("ThreatFox lists it (" + ", ".join(sorted({m.get("threat_type") or "other" for m in matches})) + ")")

    if uh_listed:
        st = uh.get("url_status")
        reasons.append(f"URLhaus: status {st}, {uh.get('payload_count', 0)} payload(s) seen" +
                       (", tags: " + ", ".join(uh["tags"]) if uh.get("tags") else ""))
        if st == "offline":
            flags.append("offline")
            if not matches:
                score -= 10
        elif st == "online":
            flags.append("online")

    # Host-level: URLhaus knows OTHER bad URLs on this host (this exact URL isn't listed).
    host_score = 0
    h = uh.get("host") or {}
    if not abusech_hit and h.get("url_count", 0) > 0 and not shared:
        online = h.get("online_urls", 0)
        host_score = 40 if online > 0 else 25
        flags.append("host_listed")
        reasons.append(f"This exact URL is not listed, but its host has {h['url_count']} URL(s) on URLhaus "
                       f"({online} online)")
    bl = _listed_blacklists(uh.get("blacklists"), h.get("blacklists"))
    if bl and not shared:
        score = max(score, 45)
        category = "malware_other" if category == "none" else category
        reasons.append("On domain blocklists: " + ", ".join(bl))

    # ---------- VirusTotal ----------
    vt_found = vt.get("status") == "found"
    det = 0
    if vt_found:
        st = vt.get("stats") or {}
        m, sus, total = st.get("malicious", 0), st.get("suspicious", 0), vt.get("total_engines", 0)
        det = m + sus
        vt_score = 85 if det >= 10 else 65 if det >= 5 else 45 if det >= 3 else 25 if det >= 1 else 0
        reasons.append(f"VirusTotal: {m} malicious, {sus} suspicious out of {total} engines"
                       + (" (carried over from the previous scan)" if vt.get("carried_over") else ""))
        if vt.get("carried_over"):
            flags.append("vt_carried_over")

        cat_hits = sum(1 for c in (vt.get("vendor_categories") or {}).values() if "phish" in str(c).lower())
        text_hits = sum(1 for t in (vt.get("tags") or []) + (vt.get("threat_names") or []) if "phish" in str(t).lower())
        phish = vt.get("phishing_engines", 0) + cat_hits + text_hits
        if phish >= 2:
            vt_score = max(vt_score, 70 if phish >= 4 else 50)
            reasons.append(f"{phish} phishing signal(s) from vendors (detections/categories)")
            if category in ("none", "malware_other"):
                category = "phishing"
            else:
                flags.append("phishing_signals")
        score = max(score, vt_score)
        if category == "none" and vt_score >= 45:
            category = "malware_other"
        if 0 < det <= 2 and not abusech_hit and phish < 2:
            flags.append("low_vt_detections")
            reasons.append("Only a couple of engines flag it: could be a false positive")
        if host_score and det == 0:
            host_score = min(host_score, 25)       # VT sees nothing wrong: host history alone is weak evidence
            reasons.append("VirusTotal shows no detections, so the host-level listing is treated as low risk")
    elif vt.get("status") in ("rate_limited", "error", "pending"):
        flags.append("vt_unavailable")
        reasons.append(vt.get("note") or "VirusTotal unavailable")
    elif vt.get("status") == "not_found":
        reasons.append("VirusTotal has no record of this URL")
    elif vt.get("status") == "disabled":
        flags.append("vt_disabled")

    if host_score:
        score = max(score, host_score)
        if host_score >= 40 and category == "none":
            category = "payload_delivery"

    # ---------- IP reputation (only present when the host is a bare IP) ----------
    ip_score, riot = 0, False
    if gn.get("status") == "observed":
        riot = bool(gn.get("riot"))
        if riot:
            flags.append("greynoise_riot")
            reasons.append(f"GreyNoise RIOT: known benign service ({gn.get('name') or 'unnamed'})")
        elif gn.get("classification") == "malicious":
            flags.append("greynoise_malicious")
            ip_score = max(ip_score, 40)
            reasons.append("GreyNoise: this IP is seen mass-scanning or attacking the internet")
        elif gn.get("classification") == "benign":
            flags.append("greynoise_benign")
            reasons.append(f"GreyNoise: benign scanner ({gn.get('name') or 'unnamed'})")
        elif gn.get("noise"):
            reasons.append("GreyNoise: IP appears in internet background noise (unclassified)")
    elif gn.get("status") == "not_observed":
        reasons.append("GreyNoise: IP not seen scanning the internet")
    elif gn.get("status") in ("rate_limited", "error"):
        flags.append("greynoise_unavailable")
        reasons.append(f"GreyNoise: {gn.get('note')}")

    ab_white = False
    if ab.get("status") == "found":
        c = ab.get("confidence", 0)
        ab_white = bool(ab.get("whitelisted"))
        ip_score = max(ip_score, 60 if c >= 75 else 40 if c >= 25 else 20 if c >= 1 else 0)
        cats = ", ".join(ab.get("top_categories") or [])
        reasons.append(f"AbuseIPDB: {c}% abuse confidence, {ab.get('total_reports', 0)} report(s) from "
                       f"{ab.get('distinct_users', 0)} reporter(s) in 90 days" + (f"; {cats}" if cats else ""))
        if ab_white:
            flags.append("abuseipdb_whitelisted")
        if ab.get("tor"):
            flags.append("tor_exit")
    elif ab.get("status") in ("rate_limited", "error"):
        flags.append("abuseipdb_unavailable")
        reasons.append(f"AbuseIPDB: {ab.get('note')}")

    if ip_score:
        if score >= 40 and ip_score >= 40:          # independent sources agree
            score = min(100, max(score, ip_score) + 5)
        else:
            score = max(score, ip_score)
        if category == "none" and ip_score >= 40:
            category = "abusive_ip"

    for name, s in (("URLhaus", uh), ("ThreatFox", tf)):
        if s.get("status") in ("error", "disabled"):
            flags.append(f"{name.lower()}_unavailable")
            reasons.append(f"{name}: {s.get('note')}")

    # ---------- final label ----------
    score = max(0, min(100, score))
    trusted = shared or riot or ab_white
    fp = abusech_hit and vt_found and det == 0 and trusted
    if fp:
        label, score = "possible_false_positive", min(score, 35)
        reasons.append("abuse.ch lists it, but VirusTotal shows no detections and the host looks like shared/benign "
                       "infrastructure: review manually before blocking")
    elif score >= 70:
        label = "malicious"
    elif score >= 40:
        label = "suspicious"
    elif score >= 1:
        label = "low_risk"
    elif riot or ab_white:
        label = "benign"
        reasons.append("Recognised as a known benign service and nothing flags it.")
    elif vt_found:
        label = "no_detections"
        reasons.append("No source flags it. This is not proof it is safe.")
    else:
        label = "unknown"
        reasons.append("No source flagged it, but VirusTotal has no data, so this is inconclusive.")

    if shared and score > 0 and not fp:
        reasons.append("Host is a CDN/shared platform: act on the specific URL/path, not the whole domain")
    return {"label": label, "category": category, "score": score,
            "flags": list(dict.fromkeys(flags)), "reasons": reasons}
