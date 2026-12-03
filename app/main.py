import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel
from . import VERSION, service
from .config import ABUSEIPDB_API_KEY, ABUSECH_AUTH_KEY, API_KEYS, CREDIT_NAME, GREYNOISE_API_KEY, VT_API_KEY
from .db import init_db

STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_):
    init_db()
    yield


app = FastAPI(title="URL Intel", version=VERSION, lifespan=lifespan,
              description="One consolidated verdict per URL from URLhaus, ThreatFox and VirusTotal.")


def require_key(x_api_key: Optional[str] = Header(default=None)):
    if API_KEYS and x_api_key not in API_KEYS:
        raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key")


auth = [Depends(require_key)]


def _scan(u, refresh=False):
    try:
        return service.scan(u, refresh=refresh)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/v1/meta")
def meta():
    """Public: lets the UI know if a key is needed and what is configured. Reveals no secrets."""
    return {"version": VERSION, "credit": CREDIT_NAME, "auth_required": bool(API_KEYS),
            "sources": {"urlhaus": bool(ABUSECH_AUTH_KEY), "threatfox": bool(ABUSECH_AUTH_KEY),
                        "virustotal": bool(VT_API_KEY), "greynoise": bool(GREYNOISE_API_KEY),
                        "abuseipdb": bool(ABUSEIPDB_API_KEY)}}


@app.get("/v1/url", dependencies=auth)
def get_url(u: str = Query(..., description="URL, domain or IP (hxxp / [.] accepted)"),
            refresh: bool = Query(False, description="true = ask the sources again")):
    return _scan(u, refresh)


class ScanBody(BaseModel):
    url: str
    refresh: bool = False


@app.post("/v1/scan", dependencies=auth)
def post_scan(body: ScanBody):
    return _scan(body.url, body.refresh)


@app.get("/v1/history", dependencies=auth)
def get_history(u: str, limit: int = Query(50, le=500)):
    try:
        return {"history": service.history(u, limit)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/v1/urls", dependencies=auth)
def get_urls(limit: int = Query(50, le=500), offset: int = 0, label: Optional[str] = None, q: Optional[str] = None):
    return service.list_urls(limit, offset, label, q)


@app.post("/v1/rescan", dependencies=auth)
def rescan(older_than_hours: int = 24, limit: int = Query(20, le=200)):
    return service.rescan_due(older_than_hours, limit)


@app.get("/v1/stats", dependencies=auth)
def get_stats():
    return service.stats()


@app.get("/v1/graph", dependencies=auth)
def get_graph(u: str):
    try:
        return service.graph(u)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/v1/report.pdf", dependencies=auth)
def report(u: str):
    from .report import build_pdf  # loaded only when needed, keeps idle memory low
    r = _scan(u)
    pdf = build_pdf(r, service.history(r["url"]))
    name = "report-" + "".join(ch if ch.isalnum() else "_" for ch in r["host"])[:50] + ".pdf"
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/v1/export", dependencies=auth)
def export(format: str = Query("json", pattern="^(json|csv|xlsx)$"), full: bool = False, defang: bool = True):
    if format == "xlsx":
        from .export_xlsx import build_xlsx
        rows, hist = service.export_detailed()
        return Response(build_xlsx(rows, hist, defang), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": 'attachment; filename="urlintel-export.xlsx"'})
    data = service.export_all(full)
    if format == "json":
        return data
    out = io.StringIO()
    cols = ["url", "host", "label", "category", "score", "first_seen", "last_scanned", "scan_count"]
    w = csv.DictWriter(out, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows(data)
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="urlintel-export.csv"'})
