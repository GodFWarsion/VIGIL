"""Scan a URL, store it, compare with the previous scan. Everything the API and UI use lives here."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from .config import STALE_HOURS
from .db import connect
from .normalize import defang, parse
from .sources import abuseipdb, greynoise, threatfox, urlhaus, virustotal
from .verdict import decide


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def gather(p):
    """Ask all three sources at the same time."""
    with ThreadPoolExecutor(5) as ex:
        jobs = {
            "urlhaus": ex.submit(urlhaus.lookup, p),
            "threatfox": ex.submit(threatfox.lookup, p),
            "virustotal": ex.submit(virustotal.lookup, p["variants"]),
        }
        if p["ip_global"]:  # IP reputation only makes sense when the host IS an IP
            jobs["greynoise"] = ex.submit(greynoise.lookup, p["host"])
            jobs["abuseipdb"] = ex.submit(abuseipdb.lookup, p["host"])
        out = {}
        for name, job in jobs.items():
            try:
                out[name] = job.result()
            except Exception as e:  # a source must never crash the scan
                out[name] = {"source": name, "status": "error", "note": str(e)[:200]}
    return out


def signature(label, category, score, src):
    uh, tf, vt, gn, ab = (src.get(k) or {} for k in ("urlhaus", "threatfox", "virustotal", "greynoise", "abuseipdb"))
    st = vt.get("stats") or {}
    return {
        "Verdict": label, "Category": category, "Score": score,
        "URLhaus status": uh.get("url_status") or uh.get("status"),
        "ThreatFox matches": len(tf.get("matches") or []),
        "VT malicious": st.get("malicious"), "VT suspicious": st.get("suspicious"),
        "AbuseIPDB score": ab.get("confidence"), "GreyNoise": gn.get("classification") or gn.get("status"),
    }


def diff(old, new):
    return [f"{k}: {old.get(k)} -> {v}" for k, v in new.items() if old.get(k) != v]


def _result(u, s, from_cache):
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(s["scanned_at"])).total_seconds() / 3600
    return {
        "url": u["url"], "url_defanged": defang(u["url"]), "host": u["host"],
        "verdict": {"label": s["label"], "category": s["category"], "score": s["score"],
                    "flags": json.loads(s["flags"]), "reasons": json.loads(s["reasons"])},
        "sources": json.loads(s["sources"]),
        "changes": json.loads(s["changes"] or "[]"),
        "scanned_at": s["scanned_at"], "first_seen": u["first_seen"], "scan_count": u["scan_count"],
        "age_hours": round(age, 1), "stale": age > STALE_HOURS, "from_cache": from_cache,
    }


def scan(raw, refresh=False):
    """Returns the stored result if we have one (unless refresh=True), otherwise scans now."""
    p = parse(raw)
    with connect() as c:
        u = c.execute("SELECT * FROM urls WHERE url=?", (p["canonical"],)).fetchone()
        prev = c.execute("SELECT * FROM scans WHERE url_id=? ORDER BY id DESC LIMIT 1", (u["id"],)).fetchone() if u else None
    if u and prev and not refresh:
        return _result(u, prev, True)

    src = gather(p)
    vt_status = src["virustotal"].get("status")
    if prev and vt_status in ("rate_limited", "error", "pending"):
        # Don't let a VT hiccup erase what we knew: keep the old VT data, clearly marked.
        old = json.loads(prev["sources"]).get("virustotal") or {}
        if old.get("status") == "found":
            src["virustotal"] = {**old, "carried_over": True,
                                 "note": f"Live VirusTotal check unavailable ({vt_status}); data from {prev['scanned_at']}."}
    v = decide(src, p["host"], p["is_ip"], p["has_userinfo"])
    changes = []
    if prev:
        old_sig = signature(prev["label"], prev["category"], prev["score"], json.loads(prev["sources"]))
        changes = diff(old_sig, signature(v["label"], v["category"], v["score"], src))

    ts = _now()
    with connect() as c:
        c.execute("INSERT OR IGNORE INTO urls (url, host, first_seen) VALUES (?,?,?)", (p["canonical"], p["host"], ts))
        uid = c.execute("SELECT id FROM urls WHERE url=?", (p["canonical"],)).fetchone()["id"]
        c.execute(
            "INSERT INTO scans (url_id, scanned_at, label, category, score, flags, reasons, sources, changes) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (uid, ts, v["label"], v["category"], v["score"], json.dumps(v["flags"]),
             json.dumps(v["reasons"]), json.dumps(src), json.dumps(changes)))
        c.execute("UPDATE urls SET last_scanned=?, label=?, category=?, score=?, scan_count=scan_count+1 WHERE id=?",
                  (ts, v["label"], v["category"], v["score"], uid))
        u = c.execute("SELECT * FROM urls WHERE id=?", (uid,)).fetchone()
        s = c.execute("SELECT * FROM scans WHERE url_id=? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    return _result(u, s, False)


def history(raw, limit=50):
    p = parse(raw)
    with connect() as c:
        rows = c.execute(
            "SELECT s.scanned_at, s.label, s.category, s.score, s.changes FROM scans s JOIN urls u ON u.id=s.url_id "
            "WHERE u.url=? ORDER BY s.id DESC LIMIT ?", (p["canonical"], limit)).fetchall()
    return [{"scanned_at": r["scanned_at"], "label": r["label"], "category": r["category"],
             "score": r["score"], "changes": json.loads(r["changes"] or "[]")} for r in rows]


def list_urls(limit=50, offset=0, label=None, q=None):
    where, args = [], []
    if label:
        where.append("label=?")
        args.append(label)
    if q:
        where.append("url LIKE ?")
        args.append(f"%{q}%")
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with connect() as c:
        total = c.execute(f"SELECT COUNT(*) n FROM urls {clause}", args).fetchone()["n"]
        rows = c.execute(f"SELECT * FROM urls {clause} ORDER BY last_scanned DESC LIMIT ? OFFSET ?",
                         args + [limit, offset]).fetchall()
    items = [{"url": r["url"], "url_defanged": defang(r["url"]), "host": r["host"], "label": r["label"],
              "category": r["category"], "score": r["score"], "first_seen": r["first_seen"],
              "last_scanned": r["last_scanned"], "scan_count": r["scan_count"]} for r in rows]
    return {"total": total, "items": items}


def stats():
    cut = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    with connect() as c:
        by_label = {r["label"]: r["n"] for r in c.execute("SELECT label, COUNT(*) n FROM urls GROUP BY label")}
        total_urls = c.execute("SELECT COUNT(*) n FROM urls").fetchone()["n"]
        total_scans = c.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
        scans_24h = c.execute("SELECT COUNT(*) n FROM scans WHERE scanned_at>=?", (cut,)).fetchone()["n"]
        changed_24h = c.execute("SELECT COUNT(*) n FROM scans WHERE scanned_at>=? AND changes!='[]'", (cut,)).fetchone()["n"]
    return {"total_urls": total_urls, "total_scans": total_scans, "scans_24h": scans_24h,
            "changed_24h": changed_24h, "by_label": by_label}


def export_all(full=False):
    data = list_urls(limit=1_000_000)["items"]
    if full:
        for it in data:
            it["scans"] = history(it["url"], limit=1000)
    return data


def rescan_due(older_than_hours=24, limit=20):
    cut = (datetime.now(timezone.utc) - timedelta(hours=older_than_hours)).isoformat(timespec="seconds")
    with connect() as c:
        urls = [r["url"] for r in c.execute(
            "SELECT url FROM urls WHERE last_scanned IS NULL OR last_scanned < ? ORDER BY last_scanned ASC LIMIT ?",
            (cut, limit))]
    results = []
    for u in urls:
        try:
            r = scan(u, refresh=True)
            results.append({"url": r["url_defanged"], "label": r["verdict"]["label"],
                            "score": r["verdict"]["score"], "changes": r["changes"]})
        except Exception as e:
            results.append({"url": defang(u), "error": str(e)[:200], "changes": []})
    return {"rescanned": len(results), "changed": [x for x in results if x["changes"]], "results": results}


def export_detailed():
    """Rows for the colour-coded Excel export: latest verdict per URL, plus the full scan history."""
    with connect() as c:
        rows = c.execute(
            "SELECT u.*, s.flags, s.reasons, s.sources FROM urls u "
            "LEFT JOIN scans s ON s.id=(SELECT MAX(id) FROM scans WHERE url_id=u.id) "
            "ORDER BY u.last_scanned DESC").fetchall()
        hist = c.execute(
            "SELECT u.url, s.scanned_at, s.label, s.score, s.changes FROM scans s JOIN urls u ON u.id=s.url_id "
            "ORDER BY s.id DESC LIMIT 5000").fetchall()
    out = []
    for r in rows:
        src = json.loads(r["sources"] or "{}")
        uh, tf, vt, gn, ab = (src.get(k) or {} for k in ("urlhaus", "threatfox", "virustotal", "greynoise", "abuseipdb"))
        out.append({
            "url": r["url"], "host": r["host"], "label": r["label"], "category": r["category"], "score": r["score"],
            "flags": ", ".join(json.loads(r["flags"] or "[]")),
            "urlhaus": uh.get("url_status") or uh.get("status"), "tf": len(tf.get("matches") or []),
            "vt_mal": (vt.get("stats") or {}).get("malicious"), "vt_total": vt.get("total_engines") or None,
            "ab": ab.get("confidence"), "gn": gn.get("classification") or gn.get("status"),
            "first_seen": r["first_seen"], "last_scanned": r["last_scanned"], "scan_count": r["scan_count"],
            "reasons": " | ".join(json.loads(r["reasons"] or "[]")),
        })
    history = [{"url": h["url"], "scanned_at": h["scanned_at"], "label": h["label"], "score": h["score"],
                "changes": " | ".join(json.loads(h["changes"] or "[]"))} for h in hist]
    return out, history


def _like(text):
    return "%" + json.dumps(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def graph(raw, max_nodes=45):
    """Relationship map built from what we already stored: same host, same malware family,
    ThreatFox IOCs and the redirect target. No extra API calls, no extra quota."""
    p = parse(raw)
    nodes, edges = {}, []

    def add(nid, label, kind, verdict=None, url=None, parent=None, center=False):
        if nid not in nodes and len(nodes) < max_nodes:
            nodes[nid] = {"id": nid, "label": label, "kind": kind, "verdict": verdict, "url": url,
                          "parent": parent, "center": center}
        if parent and nid in nodes and parent in nodes:
            edges.append({"from": parent, "to": nid})

    with connect() as c:
        u = c.execute("SELECT * FROM urls WHERE url=?", (p["canonical"],)).fetchone()
        if not u:
            return {"nodes": [], "edges": []}
        s = c.execute("SELECT sources FROM scans WHERE url_id=? ORDER BY id DESC LIMIT 1", (u["id"],)).fetchone()
        src = json.loads(s["sources"]) if s else {}
        me = "url:" + u["url"]
        add(me, u["url"].split("://", 1)[-1][:40], "url", u["label"], u["url"], center=True)
        hid = "host:" + u["host"]
        add(hid, u["host"], "host", parent=me)
        for r in c.execute("SELECT url, label FROM urls WHERE host=? AND id!=? ORDER BY last_scanned DESC LIMIT 12",
                           (u["host"], u["id"])):
            add("url:" + r["url"], r["url"].split("://", 1)[-1][:40], "url", r["label"], r["url"], parent=hid)

        vt, tf, uh = (src.get(k) or {} for k in ("virustotal", "threatfox", "urlhaus"))
        fu = vt.get("final_url")
        if fu and fu.rstrip("/") != u["url"].rstrip("/"):
            row = c.execute("SELECT label FROM urls WHERE url=?", (fu,)).fetchone()
            add("url:" + fu, fu.split("://", 1)[-1][:40], "url", row["label"] if row else None, fu, parent=me)

        fams = sorted({m["malware"] for m in tf.get("matches") or [] if m.get("malware")} | set(uh.get("payload_families") or []))
        for fam in fams[:5]:
            fid = "fam:" + fam
            add(fid, fam, "family", parent=me)
            for r in c.execute(
                    "SELECT u2.url, u2.label FROM urls u2 JOIN scans s2 ON s2.id=(SELECT MAX(id) FROM scans WHERE url_id=u2.id) "
                    "WHERE u2.id!=? AND s2.sources LIKE ? ESCAPE '\\' LIMIT 8", (u["id"], _like(fam))):
                add("url:" + r["url"], r["url"].split("://", 1)[-1][:40], "url", r["label"], r["url"], parent=fid)
        for m in (tf.get("matches") or [])[:6]:
            if m.get("ioc") and m["ioc"] not in (u["url"], u["host"]):
                add("ioc:" + m["ioc"], m["ioc"][:40], "ioc", parent=me)
    return {"nodes": list(nodes.values()), "edges": edges}
