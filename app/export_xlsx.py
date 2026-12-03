"""Colour-coded Excel export (CSV cannot hold colours). Verdict cells are tinted by judgement."""
from io import BytesIO
from .normalize import defang

FILLS = {  # light tints so black text stays readable
    "malicious": "F4B6B6", "suspicious": "FBCB9A", "low_risk": "FBEBA0", "no_detections": "B9E4C4",
    "benign": "A8E6DC", "unknown": "D9DCE1", "possible_false_positive": "C9D5F5",
}
LABELS = {"malicious": "Malicious", "suspicious": "Suspicious", "low_risk": "Low risk", "no_detections": "No detections",
          "benign": "Benign", "unknown": "Unknown", "possible_false_positive": "Possible false positive"}
COLS = [("URL", "url", 62), ("Host", "host", 22), ("Verdict", "label", 22), ("Category", "category", 18),
        ("Score", "score", 8), ("Flags", "flags", 32), ("URLhaus", "urlhaus", 12), ("ThreatFox hits", "tf", 10),
        ("VT malicious", "vt_mal", 10), ("VT engines", "vt_total", 10), ("AbuseIPDB %", "ab", 11),
        ("GreyNoise", "gn", 13), ("First seen", "first_seen", 21), ("Last scanned", "last_scanned", 21),
        ("Scans", "scan_count", 7), ("Why", "reasons", 90)]


def _safe(v):
    """Stop spreadsheet formula injection from text that came from third parties."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v


def build_xlsx(rows, history, defang_urls=True):
    from openpyxl import Workbook
    from openpyxl.formatting.rule import ColorScaleRule
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "URL verdicts"
    head = PatternFill("solid", fgColor="1D4ED8")
    for i, (title, _, width) in enumerate(COLS, 1):
        c = ws.cell(row=1, column=i, value=title)
        c.font, c.fill = Font(bold=True, color="FFFFFF"), head
        ws.column_dimensions[get_column_letter(i)].width = width
    for r, row in enumerate(rows, 2):
        for i, (_, key, _) in enumerate(COLS, 1):
            v = row.get(key)
            if key == "url" and defang_urls and v:
                v = defang(v)
            if key == "label":
                v = LABELS.get(v, v)
            ws.cell(row=r, column=i, value=_safe(v))
        fill = PatternFill("solid", fgColor=FILLS.get(row.get("label"), "FFFFFF"))
        for col in (3, 4):  # Verdict + Category share the verdict colour
            ws.cell(row=r, column=col).fill = fill
            ws.cell(row=r, column=col).font = Font(bold=(col == 3))
        ws.cell(row=r, column=16).alignment = Alignment(wrap_text=False)
    last = max(len(rows) + 1, 2)
    scale = lambda: ColorScaleRule(start_type="num", start_value=0, start_color="B9E4C4",
                                   mid_type="num", mid_value=50, mid_color="FBEBA0",
                                   end_type="num", end_value=100, end_color="F4B6B6")
    ws.conditional_formatting.add(f"E2:E{last}", scale())   # Score
    ws.conditional_formatting.add(f"K2:K{last}", scale())   # AbuseIPDB %
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(COLS))}{last}"

    hs = wb.create_sheet("Scan history")
    for i, (t, w) in enumerate([("URL", 62), ("Scanned (UTC)", 24), ("Verdict", 22), ("Score", 8), ("What changed", 90)], 1):
        c = hs.cell(row=1, column=i, value=t)
        c.font, c.fill = Font(bold=True, color="FFFFFF"), head
        hs.column_dimensions[get_column_letter(i)].width = w
    for r, h in enumerate(history, 2):
        url = defang(h["url"]) if defang_urls else h["url"]
        for i, v in enumerate([url, h["scanned_at"], LABELS.get(h["label"], h["label"]), h["score"], h["changes"]], 1):
            hs.cell(row=r, column=i, value=_safe(v))
        hs.cell(row=r, column=3).fill = PatternFill("solid", fgColor=FILLS.get(h["label"], "FFFFFF"))
    hs.freeze_panes = "A2"
    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()
