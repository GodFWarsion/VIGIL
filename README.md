# URL Intel

Type a URL, domain or IP. Get **one consolidated verdict** built from **URLhaus**, **ThreatFox** and **VirusTotal**
(including what ~70 other vendors say), plus **GreyNoise** and **AbuseIPDB** when the URL's host is a bare IP, stored so you can **rescan later and see what changed**.
Indicators only: no samples, no hosting/owner lookups. The tool never visits the URL itself.

## What you get
- One page: verdict (malicious / suspicious / low risk / no detections / unknown / possible false positive),
  category (C2, payload delivery/dropper, phishing, other malware), score, flags (CDN/shared host, offline, IP host...) and plain-English reasons
- Per-source panels, VirusTotal vendor list and vendor categories
- Every lookup is saved; rescan any time; history shows when a verdict changed
- Relationship graph from your own stored scans (same host, same malware family, ThreatFox IOCs, redirect target); click a node to open it
- Search and filter your stored lookups
- PDF report per URL; **colour-coded Excel export** (verdict cells tinted by judgement, score colour scale, history sheet); CSV/JSON; backups
- Three themes: dark (GreyNoise-style, default), black & white, blue. Verdict colours are tuned per theme
- API (with optional API key) for dashboards and other tools: open `/docs` for the interactive reference
- Light on resources: one small Python process + one SQLite file (no database server, no background worker)

## Start it (pick ONE way)

First, once: get a free Auth-Key at https://auth.abuse.ch/ and a free VirusTotal API key (GreyNoise community and AbuseIPDB keys are optional extras), then
copy `.env.example` to `.env` and paste the keys in.

**A. Without Docker (lightest)**
- Windows: double-click `run.bat`  |  Linux/macOS: `./run.sh`
- Open http://127.0.0.1:8000. Close the window when you're done.

**B. With Docker (the app is capped at 256 MB RAM, half a CPU)**
  Note: on Windows, Docker Desktop itself runs a background Linux VM that can use gigabytes and may clash with VMware/VirtualBox
  if both want the hypervisor. If you run analysis VMs on this laptop, prefer option A here and keep Docker for a server.
- Start: `docker compose up -d`   Stop: `docker compose stop`   (data stays in `./data`)
- It does not auto-start with your PC, so it never competes with your other tools.

## Using it
1. Paste a URL, press **Scan**. Stored URLs open instantly from storage (no quota used).
2. **Rescan** (or tick "force") asks all three sources again; changes are listed on the card and in history.
3. **PDF report** downloads a report. **Rescan stale** re-checks everything older than 24h.
4. Themes: the Theme button cycles blue / black-white / dark.

## API quick look
Header `X-API-Key: <key>` is required only if you set `API_KEYS` in `.env`.

    GET  /v1/url?u=<url>&refresh=false     consolidated result (stored, or scanned if new)
    POST /v1/scan   {"url": "...", "refresh": true}
    GET  /v1/history?u=<url>               every scan + what changed
    GET  /v1/graph?u=<url>                 nodes/edges for the relationship graph
    GET  /v1/urls?label=malicious&limit=50 stored URLs
    GET  /v1/stats                         counts (good for dashboards)
    POST /v1/rescan?older_than_hours=24    recheck stale URLs
    GET  /v1/report.pdf?u=<url>            PDF
    GET  /v1/export?format=xlsx|csv|json&full=true

    curl -H "X-API-Key: KEY" "http://127.0.0.1:8000/v1/url?u=hxxp://example[.]com/a"

Dashboards: Grafana (Infinity data source) or OpenSearch Dashboards can read `/v1/urls` and `/v1/stats`; n8n and
TheHive/Cortex can call `/v1/url`.

## Daily rescan + backup (optional)
    python -m app.rescan --hours 24 --limit 50     # prints which URLs changed
    python -m app.backup                           # copies the database to ./backups
Schedule them with Windows Task Scheduler or cron. Copy `./data` or `./backups` to another drive or private cloud for redundancy.

## Safety and limits
- VirusTotal free tier: ~4 requests/minute, 500/day, non-commercial. Stored results exist to save that quota.
- By default URLs unknown to VirusTotal are NOT submitted to it (`VT_SUBMIT_UNKNOWN=false`), since submitting makes the URL visible to others.
- Check each service's terms before publishing its data publicly. Keep this private/research use.
- The tool listens on 127.0.0.1 only. If you ever expose it, set `API_KEYS` first.
- GreyNoise and AbuseIPDB are queried only when the URL's host is a public IP address (no DNS lookups are made for domains).
- Scores are rule-based aids, not truth. Rules live in `app/verdict.py`.

## Tests
    python -m unittest tests.test_core -v     # no internet or keys needed

## Put it on GitHub
    git init
    git add .
    git status          # make sure .env and data/ are NOT listed
    git commit -m "URL Intel v0.2"
    # create an empty PRIVATE repo on github.com, then:
    git remote add origin https://github.com/<you>/url-intel.git
    git branch -M main
    git push -u origin main

## Where things are
    app/sources/*.py   one file per intel source (add a source = copy one)
    app/verdict.py     the rules that merge sources into one verdict
    app/service.py     scan, store, compare with previous scan
    app/main.py        API   |   app/report.py PDF   |   app/static/index.html the page

## Credits
Built by Pratyush Nair with Claude (Anthropic). Data from abuse.ch (URLhaus, ThreatFox) and VirusTotal.
