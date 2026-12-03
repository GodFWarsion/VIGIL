"""PDF report for one URL (reportlab). Text is sanitised to latin-1, which the built-in PDF fonts support."""
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from .config import CREDIT_NAME

BLUE = colors.HexColor("#1d4ed8")
INK = colors.HexColor("#0f2547")
LINE = colors.HexColor("#d7e3f8")
LABEL_COLORS = {
    "malicious": "#b91c1c", "suspicious": "#c2410c", "low_risk": "#a16207", "no_detections": "#15803d",
    "benign": "#0d9488", "unknown": "#6b7280", "possible_false_positive": "#0369a1",
}
LABEL_NAMES = {
    "malicious": "MALICIOUS", "suspicious": "SUSPICIOUS", "low_risk": "LOW RISK", "no_detections": "NO DETECTIONS",
    "benign": "BENIGN", "unknown": "UNKNOWN", "possible_false_positive": "POSSIBLE FALSE POSITIVE",
}
CAT_NAMES = {"c2": "C2 / botnet", "payload_delivery": "Payload delivery / dropper", "phishing": "Phishing",
             "malware_other": "Other malware", "abusive_ip": "Abusive IP", "none": "No category"}

_ss = getSampleStyleSheet()
BODY = ParagraphStyle("b", parent=_ss["BodyText"], fontSize=8.5, leading=11, textColor=INK, wordWrap="CJK")
BOLD = ParagraphStyle("bb", parent=BODY, fontName="Helvetica-Bold")
H2 = ParagraphStyle("h2", parent=_ss["Heading2"], fontSize=12, textColor=BLUE, spaceBefore=10, spaceAfter=4)
TITLE = ParagraphStyle("t", parent=_ss["Title"], fontSize=20, textColor=BLUE, alignment=0)


def _s(x):
    t = "-" if x is None or x == "" else str(x)
    return escape(t.encode("latin-1", "replace").decode("latin-1"))


def P(x, style=BODY):
    return Paragraph(_s(x), style)


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.25, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eaf1ff")))
    t.setStyle(TableStyle(style))
    return t


def _kv(pairs):
    return _table([[P(k, BOLD), P(v)] for k, v in pairs if v not in (None, "", [], {})], [38, 132], header=False)


def build_pdf(r: dict, history: list) -> bytes:
    v, s = r["verdict"], r["sources"]
    uh, tf, vt = s.get("urlhaus") or {}, s.get("threatfox") or {}, s.get("virustotal") or {}
    story = [P("URL Intelligence Report", TITLE), P(r["url_defanged"], BOLD), Spacer(1, 4)]
    story.append(_kv([("Host", r["host"]), ("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
                      ("Last scanned", r["scanned_at"]), ("First seen", r["first_seen"]),
                      ("Total scans", r["scan_count"])]))
    color = colors.HexColor(LABEL_COLORS.get(v["label"], "#6b7280"))
    banner = Table([[Paragraph(
        f'<font color="white"><b>{_s(LABEL_NAMES.get(v["label"], v["label"]))}</b> &nbsp;|&nbsp; '
        f'{_s(CAT_NAMES.get(v["category"], v["category"]))} &nbsp;|&nbsp; score {v["score"]}/100</font>',
        ParagraphStyle("bn", parent=BODY, fontSize=12, leading=15))]], colWidths=[170 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), color), ("TOPPADDING", (0, 0), (-1, -1), 8),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 8), ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    story += [Spacer(1, 8), banner]
    if v["flags"]:
        story.append(P("Flags: " + ", ".join(v["flags"])))
    story.append(P("Why this verdict", H2))
    story += [P("- " + x) for x in v["reasons"]]
    if r["changes"]:
        story += [P("Changed since previous scan", H2)] + [P("- " + c) for c in r["changes"]]

    story.append(P("URLhaus", H2))
    h = uh.get("host") or {}
    story.append(_kv([("Status", uh.get("status")), ("URL status", uh.get("url_status")), ("Threat", uh.get("threat")),
                      ("Date added", uh.get("date_added")), ("Last online", uh.get("last_online")),
                      ("Tags", ", ".join(uh.get("tags") or [])),
                      ("Payloads seen", f'{uh.get("payload_count")} ({", ".join(uh.get("payload_families") or []) or "no family"})'
                       if uh.get("payload_count") is not None else None),
                      ("Blocklists", ", ".join(f"{k}: {x}" for k, x in (uh.get("blacklists") or {}).items())),
                      ("Host-level", f'{h.get("url_count", 0)} URL(s) listed, {h.get("online_urls", 0)} online' if h else None),
                      ("Note", uh.get("note"))]))

    story.append(P("ThreatFox", H2))
    if tf.get("matches"):
        rows = [[P(x, BOLD) for x in ("Matched on", "IOC", "Threat", "Malware", "Conf.", "First seen")]]
        rows += [[P(m["matched_on"]), P(m["ioc"]), P(m["threat_type"]), P(m["malware"]), P(m["confidence"]),
                  P(m["first_seen"])] for m in tf["matches"]]
        story.append(_table(rows, [20, 55, 25, 30, 12, 28]))
    else:
        story.append(P(tf.get("note") or f'Status: {tf.get("status")}. No matching IOCs.'))

    story.append(P("VirusTotal (other vendors)", H2))
    st = vt.get("stats") or {}
    story.append(_kv([("Status", vt.get("status")),
                      ("Detections", f'{st.get("malicious", 0)} malicious, {st.get("suspicious", 0)} suspicious, '
                                     f'{st.get("harmless", 0)} harmless, {st.get("undetected", 0)} undetected '
                                     f'(of {vt.get("total_engines", 0)})' if st else None),
                      ("Reputation", vt.get("reputation")), ("Threat names", ", ".join(vt.get("threat_names") or [])),
                      ("Tags", ", ".join(vt.get("tags") or [])), ("Last analysis", vt.get("last_analysis")),
                      ("Final URL", vt.get("final_url")), ("Note", vt.get("note"))]))
    if vt.get("flagged_engines"):
        rows = [[P(x, BOLD) for x in ("Engine", "Verdict", "Result")]]
        rows += [[P(e["engine"]), P(e["category"]), P(e["result"])] for e in vt["flagged_engines"]]
        story += [Spacer(1, 4), _table(rows, [60, 30, 80])]
    if vt.get("vendor_categories"):
        story += [Spacer(1, 4), P("Vendor categories: " + "; ".join(f"{k}: {x}" for k, x in vt["vendor_categories"].items()))]

    gn, ab = s.get("greynoise"), s.get("abuseipdb")
    if gn:
        story.append(P("GreyNoise (IP host)", H2))
        story.append(_kv([("Status", gn.get("status")), ("Classification", gn.get("classification")),
                          ("Internet noise", gn.get("noise")), ("RIOT benign service", gn.get("riot")),
                          ("Name", gn.get("name")), ("Last seen", gn.get("last_seen")), ("Note", gn.get("note"))]))
    if ab:
        story.append(P("AbuseIPDB (IP host)", H2))
        story.append(_kv([("Status", ab.get("status")),
                          ("Abuse confidence", f'{ab["confidence"]}%' if ab.get("confidence") is not None else None),
                          ("Reports (90 days)", ab.get("total_reports")), ("Distinct reporters", ab.get("distinct_users")),
                          ("Last reported", ab.get("last_reported")), ("Top categories", ", ".join(ab.get("top_categories") or [])),
                          ("Whitelisted", ab.get("whitelisted")), ("Tor exit", ab.get("tor")), ("Note", ab.get("note"))]))

    if history:
        story.append(P("Scan history", H2))
        rows = [[P(x, BOLD) for x in ("Scanned (UTC)", "Verdict", "Score", "Changes")]]
        rows += [[P(x["scanned_at"]), P(x["label"]), P(x["score"]), P("; ".join(x["changes"]) or "-")] for x in history[:30]]
        story.append(_table(rows, [44, 30, 14, 82]))

    story += [Spacer(1, 10), P("Metadata only. Compiled from public threat-intelligence services; automated verdicts can be "
                               "wrong. Verify before blocking or acting.", ParagraphStyle("d", parent=BODY, textColor=colors.grey))]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawCentredString(A4[0] / 2, 8 * mm, _s_plain(f"URL Intel - built by {CREDIT_NAME} with Claude (Anthropic) - page {doc.page}"))
        canvas.restoreState()

    buf = BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=16 * mm,
                      bottomMargin=16 * mm, title="URL Intelligence Report", author=CREDIT_NAME).build(
        story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def _s_plain(t):
    return str(t).encode("latin-1", "replace").decode("latin-1")
