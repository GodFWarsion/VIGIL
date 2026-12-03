# PROJECT_CONTEXT: paste this file at the start of a new chat to continue without re-explaining

**Owner:** Pratyush Nair, malware researcher, NOT a professional developer. Explain step by step, give exact commands,
prefer small changes, one task per chat. Built with Claude.

**What it is:** URL Intel. User enters a URL/domain/IP; the app queries URLhaus + ThreatFox + VirusTotal and shows ONE
consolidated verdict (c2 / payload_delivery / phishing / malware_other; malicious / suspicious / low_risk /
no_detections / unknown / possible_false_positive) with reasons, flags (CDN/shared host, offline, IP host...), vendor
reputation from VirusTotal, history of scans and what changed. Indicators only: no samples/hashes, no hosting/owner info.
Never fetches the URL itself. GreyNoise + AbuseIPDB are added only when the host is a public IP.

**Stack:** Python 3.12, FastAPI, SQLite (file in ./data), httpx, reportlab (PDF), one static HTML page (vanilla JS, 3 themes).
On-demand design: no worker/Postgres. Docker optional (256 MB limit); `run.bat`/`run.sh` run it without Docker.

**Key files:** app/sources/{urlhaus,threatfox,virustotal,greynoise,abuseipdb}.py (API calls) | app/verdict.py (rules) | app/service.py
(scan/store/diff/rescan/export) | app/main.py (API, X-API-Key optional via API_KEYS) | app/report.py (PDF) | app/export_xlsx.py (colour Excel) | service.graph() (relationship graph) |
app/static/index.html (UI) | tests/test_core.py (14 tests, offline) | docs/ROADMAP.md (plan).

**Decisions:** SQLite over Postgres (light). VT free tier 4/min so results are cached in DB; VT outage keeps previous VT data
marked carried_over. VT_SUBMIT_UNKNOWN=false by default (privacy). URLs are defanged in UI/PDF. Credit footer from CREDIT_NAME.

**Status:** v0.3. User confirmed v0.2 works live (URLhaus, ThreatFox, VirusTotal, PDF, CSV, JSON). v0.3 added GreyNoise, AbuseIPDB,
benign label, dark GreyNoise-style theme with per-theme verdict colours, Excel export, relationship graph, stored-URL search.
GreyNoise/AbuseIPDB field names are NOT yet verified against live responses. VT's own Graph is a paid feature, so the graph here is our own.
Host-only URLhaus listings with clean VirusTotal now score low_risk (example.com was wrongly 'suspicious').

**Next step:** see docs/ROADMAP.md, "Phase 1".
