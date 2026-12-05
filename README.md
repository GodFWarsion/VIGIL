<p align="center">
  <img src="images/banner.svg" alt="VIGIL: URL threat-intelligence aggregator" width="100%">
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/API-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/storage-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Docker ready" src="https://img.shields.io/badge/docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-3DA639?style=flat-square">
  <img alt="Scope: indicators only" src="https://img.shields.io/badge/scope-indicators%20only-111111?style=flat-square">
  <img alt="Built with Claude" src="https://img.shields.io/badge/built%20with-Claude-D97757?style=flat-square">
</p>

# VIGIL 

**One lookup. One consolidated verdict. Full history.**

VIGIL is a lightweight URL threat-intelligence aggregator for malware researchers and analysts. Paste a URL, domain or IP and VIGIL queries multiple public threat-intelligence services, merges their answers into a single explained verdict (C2, payload delivery, phishing, false positive, benign and so on), stores the result, and lets you rescan later to see whether the verdict has changed.

It handles **indicators only**: no malware samples, no file hashes, no hosting or ownership lookups. VIGIL never connects to the URL itself; the URL is only sent as text to the intelligence services.

> Built by Pratyush Nair with Claude (Anthropic). Private research project.

---

## Table of contents

1. [Features](#features)
2. [How it works](#how-it-works)
3. [Data sources](#data-sources)
4. [The verdict model](#the-verdict-model)
5. [Quick start](#quick-start)
6. [Configuration](#configuration)
7. [Using VIGIL](#using-vigil)
8. [API reference](#api-reference)
9. [Integrations](#integrations)
10. [Operations: rescans, backups, updates](#operations-rescans-backups-updates)
11. [Deploying for several devices](#deploying-for-several-devices)
12. [Project structure](#project-structure)
13. [Development guide](#development-guide)
14. [Security, privacy and responsible use](#security-privacy-and-responsible-use)
15. [Limitations](#limitations)
16. [Troubleshooting](#troubleshooting)
17. [Roadmap and future scope](#roadmap-and-future-scope)
18. [Credits](#credits)

---

## Features

- **Consolidated verdict** per URL with a score (0-100), a category, flags and plain-English reasons explaining why.
- **Five intelligence sources** in one place: URLhaus, ThreatFox, VirusTotal, plus GreyNoise and AbuseIPDB when the URL's host is a public IP address.
- **Vendor reputation**: which VirusTotal engines flag the URL, and how other vendors categorise it.
- **Stored lookups and history**: every scan is saved. Rescan any time; VIGIL records what changed between scans (for example `Verdict: no_detections -> malicious`).
- **Search and filter** your stored URLs by text or verdict.
- **Relationship graph** built from your own stored scans: URLs that share a host, malware family, ThreatFox IOC or redirect target. It costs no extra API quota.
- **Reports and exports**: PDF report per URL, colour-coded Excel workbook (verdict cells tinted by judgement, score colour scale, history sheet), CSV and JSON.
- **REST API** with optional API-key protection, an interactive `/docs` page, and a `/v1/stats` endpoint for dashboards.
- **Safe by default**: URLs are defanged in the UI, PDF and Excel; input is validated; listens on `127.0.0.1` only.
- **Light on resources**: one small Python process and one SQLite file. No database server, no background workers.
- **Three themes**: dark (default), black and white, and blue, each with its own verdict colours.

## How it works

```mermaid
flowchart LR
    A[Analyst: browser or API client] --> V[VIGIL: web page + REST API]
    V <--> D[(SQLite: URLs, scans, history)]
    V --> UH[URLhaus]
    V --> TF[ThreatFox]
    V --> VT[VirusTotal]
    V -. IP hosts only .-> GN[GreyNoise]
    V -. IP hosts only .-> AB[AbuseIPDB]
```

1. You submit a URL. VIGIL cleans it (refangs `hxxp` and `[.]`, canonicalises it) and checks whether it is already stored.
2. If it is stored (and you did not ask for a rescan), the saved result is returned instantly. This saves your API quota.
3. Otherwise the sources are queried in parallel, and the verdict rules in `app/verdict.py` merge their answers.
4. The result is saved with a timestamp. If an earlier scan exists, the differences are recorded as "changes".
5. If VirusTotal is rate-limited or down during a rescan, the previous VirusTotal data is kept and clearly marked, so one hiccup does not flip a verdict.

## Data sources

| Source | What it contributes | Needs | Applies to |
|---|---|---|---|
| [URLhaus](https://urlhaus.abuse.ch/) (abuse.ch) | Known malware-distribution URLs: status (online/offline), threat, tags, payload family names, domain blocklists, other bad URLs on the same host | Free abuse.ch Auth-Key | All URLs |
| [ThreatFox](https://threatfox.abuse.ch/) (abuse.ch) | IOC matches for the URL, host and ip:port: threat type (for example C2 or payload delivery), malware family, confidence | Same abuse.ch Auth-Key | All URLs |
| [VirusTotal](https://www.virustotal.com/) | Detections from about 70 vendors, per-vendor categories, reputation, threat names, final URL after redirects | Free VirusTotal API key | All URLs |
| [GreyNoise](https://www.greynoise.io/) (community API) | Whether an IP is mass-scanning the internet, or is a known-benign service (RIOT) | Free community key (optional) | URLs whose host is a public IP |
| [AbuseIPDB](https://www.abuseipdb.com/) | Abuse confidence score, report counts and report categories over 90 days | Free key (optional) | URLs whose host is a public IP |

Free-tier quotas and terms change, so check each provider's current documentation. VIGIL rate-limits itself on VirusTotal (default 4 requests per minute) and caches everything it stores.

## The verdict model

### Labels

| Label | Meaning |
|---|---|
| `malicious` | Strong evidence (score 70 or more) |
| `suspicious` | Meaningful evidence, needs review (40-69) |
| `low_risk` | Weak signals only (1-39) |
| `no_detections` | Known to VirusTotal, nothing flags it. Not proof of safety |
| `benign` | Recognised as a known benign service (GreyNoise RIOT or AbuseIPDB whitelist) and nothing flags it |
| `possible_false_positive` | A feed lists it, but VirusTotal shows no detections and the host is a CDN, shared platform or known-benign service. Review before blocking |
| `unknown` | Nothing flagged it, but there is not enough data to say more |

### Categories

`c2`, `payload_delivery` (dropper), `phishing`, `malware_other`, `abusive_ip`, or `none`.

### Default scoring rules

| Evidence | Effect |
|---|---|
| ThreatFox botnet C2, confidence 75 or more / below 75 | score 90 / 75, category `c2` |
| ThreatFox payload delivery, or URLhaus lists the URL | score 80, category `payload_delivery` |
| URLhaus entry is offline and ThreatFox has no match | minus 10 |
| ThreatFox other threat type | score 65 |
| URLhaus domain blocklists (Spamhaus DBL, SURBL) | at least 45 |
| URLhaus lists the host (not this exact URL): URLs online / none online | 40 / 25 (capped at 25 if VirusTotal shows no detections) |
| VirusTotal malicious plus suspicious: 10+ / 5+ / 3+ / 1+ | 85 / 65 / 45 / 25 |
| Phishing signals from vendors: 2+ / 4+ | at least 50 / 70, category `phishing` |
| GreyNoise classifies the IP as malicious | at least 40 |
| AbuseIPDB confidence: 75+ / 25+ / 1+ | at least 60 / 40 / 20 |
| Two independent sources both at 40 or more | plus 5 |

These are starting values, not truth. Every number lives in `app/verdict.py` and is meant to be tuned as you learn what is noisy.

### Flags

`cdn_shared_host`, `url_shortener`, `ip_literal_host`, `userinfo_in_url`, `online`, `offline`, `host_listed`, `phishing_signals`, `low_vt_detections`, `greynoise_riot`, `greynoise_malicious`, `greynoise_benign`, `abuseipdb_whitelisted`, `tor_exit`, and availability flags such as `vt_unavailable` and `vt_carried_over`.

## Quick start

### Prerequisites

- Python 3.10 or newer (for the non-Docker route), or Docker
- Git (to clone and version the project)
- Free API keys:
  - abuse.ch Auth-Key (URLhaus and ThreatFox): https://auth.abuse.ch/
  - VirusTotal API key: from your VirusTotal account
  - Optional: GreyNoise community key and AbuseIPDB key

### 1. Get the code

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
```

### 2. Add your keys

```bash
# Windows
copy .env.example .env
notepad .env

# Linux / macOS
cp .env.example .env
nano .env
```

Never commit `.env`. It is already listed in `.gitignore`.

### 3. Start it (choose one)

**Option A: without Docker (lightest, recommended on a laptop that also runs VMs)**

```bash
# Windows: double-click run.bat, or in a terminal:
run.bat

# Linux / macOS:
./run.sh
```

The script creates a virtual environment, installs dependencies, and starts the server.

**Option B: Docker (the container is capped at 256 MB RAM and half a CPU)**

```bash
docker compose up -d --build     # start in the background
docker compose logs -f           # optional: watch logs
docker compose stop              # stop when you are done (data is kept)
```

Docker Desktop on Windows runs its own background Linux VM, which can be heavier than VIGIL itself and may conflict with other hypervisors. Prefer Option A on a machine that runs analysis VMs.

### 4. Open it

Go to **http://127.0.0.1:8000** and scan a URL. The interactive API reference is at **http://127.0.0.1:8000/docs**.

## Configuration

Settings live in `.env` (copy from `.env.example`).

| Variable | Default | Purpose |
|---|---|---|
| `ABUSECH_AUTH_KEY` | empty | abuse.ch key for URLhaus and ThreatFox |
| `VT_API_KEY` | empty | VirusTotal API key |
| `GREYNOISE_API_KEY` | empty | Optional. Enables GreyNoise for IP-host URLs |
| `ABUSEIPDB_API_KEY` | empty | Optional. Enables AbuseIPDB for IP-host URLs |
| `API_KEYS` | empty | Comma-separated keys other apps must send in the `X-API-Key` header. Empty means open, which is fine only when VIGIL is reachable from your own PC |
| `CREDIT_NAME` | `Pratyush Nair` | Name shown in the footer and reports |
| `VT_REQUESTS_PER_MINUTE` | `4` | Self-imposed VirusTotal rate limit |
| `VT_SUBMIT_UNKNOWN` | `false` | If `true`, URLs unknown to VirusTotal are submitted to it, which makes the URL visible to VirusTotal and its community |
| `STALE_HOURS` | `24` | Age after which a stored result is marked stale |
| `DB_PATH` | `./data/urlintel.db` | SQLite file location (Docker sets this for you) |
| `BACKUP_DIR` | `./backups` | Where backups are written |

If a source's key is missing, that source is shown as "not configured" and the verdict is built from the rest.

## Using VIGIL

1. **Scan**: paste a URL, domain or IP (`hxxp` and `[.]` are accepted) and press Scan.
2. **Read the verdict card**: label, category, score, flags and reasons. Below it are per-source panels, the relationship graph, and the scan history.
3. **Rescan**: press Rescan (or tick "Force a fresh rescan") to ask all sources again. Changes are shown on the card and in history.
4. **Stored lookups**: every URL you scan is listed at the bottom. Use the search box and verdict filter; click a row to reopen it from storage without using any API quota.
5. **Export**: PDF report per URL, Excel (colour-coded), CSV or JSON for everything stored.
6. **Themes**: the Theme button cycles dark, black and white, and blue.

## API reference

All endpoints are under `/v1`. If `API_KEYS` is set, send `X-API-Key: <key>` with every request except `/health` and `/v1/meta`. The interactive reference is at `/docs`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/url?u=<url>&refresh=false` | Consolidated result. Returns the stored result, or scans if the URL is new. `refresh=true` forces a rescan |
| POST | `/v1/scan` | Same as above with a JSON body: `{"url": "...", "refresh": false}` |
| GET | `/v1/history?u=<url>` | Every scan of a URL and what changed |
| GET | `/v1/urls?limit=50&offset=0&label=malicious&q=text` | List and search stored URLs |
| POST | `/v1/rescan?older_than_hours=24&limit=20` | Rescan stored URLs not checked recently |
| GET | `/v1/stats` | Totals, counts per verdict, scans and changes in the last 24 hours |
| GET | `/v1/graph?u=<url>` | Nodes and edges for the relationship graph |
| GET | `/v1/report.pdf?u=<url>` | PDF report |
| GET | `/v1/export?format=xlsx\|csv\|json&full=false&defang=true` | Export everything stored |
| GET | `/v1/meta` | Version and which sources are configured (no secrets) |
| GET | `/health` | Liveness check |

### Examples

```bash
curl -H "X-API-Key: YOUR_KEY" \
  "http://127.0.0.1:8000/v1/url?u=hxxp://example[.]com/path"

curl -X POST -H "X-API-Key: YOUR_KEY" -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/path", "refresh": true}' \
  http://127.0.0.1:8000/v1/scan

curl -H "X-API-Key: YOUR_KEY" "http://127.0.0.1:8000/v1/urls?label=malicious&limit=20"
```

### Response shape (abridged)

```json
{
  "url": "http://203.0.113.7:8080/bins/x86",
  "url_defanged": "hxxp://203[.]0[.]113[.]7:8080/bins/x86",
  "host": "203.0.113.7",
  "verdict": {
    "label": "malicious",
    "category": "c2",
    "score": 90,
    "flags": ["ip_literal_host", "online"],
    "reasons": ["ThreatFox lists it as botnet C2 (confidence 80%)", "..."]
  },
  "sources": { "urlhaus": {}, "threatfox": {}, "virustotal": {}, "greynoise": {}, "abuseipdb": {} },
  "changes": ["Verdict: unknown -> malicious"],
  "scanned_at": "2026-11-27T14:15:29+00:00",
  "scan_count": 2,
  "stale": false,
  "from_cache": false
}
```

The `greynoise` and `abuseipdb` entries appear only for IP-host URLs.

## Integrations

VIGIL is a plain JSON-over-HTTP service, so most tools can use it:

- **Grafana**: add the Infinity data source, point it at `/v1/urls` and `/v1/stats` with the `X-API-Key` header, and build panels for verdict counts and recent changes. OpenSearch Dashboards can ingest the same endpoints through a small scheduled script.
- **n8n and other automation tools**: call `/v1/url` from an HTTP request node and branch on `verdict.label`.
- **TheHive / Cortex, SOAR playbooks**: wrap `/v1/url` in a small analyzer or playbook step.
- **Scripts**: any language that can send an HTTP GET with a header.

## Operations: rescans, backups, updates

### Rescan stored URLs

```bash
# Activate the virtual environment first (Windows: .venv\Scripts\activate, Linux/macOS: . .venv/bin/activate)
python -m app.rescan --hours 24 --limit 4
```

It prints which URLs changed. Keep `--limit` close to your VirusTotal quota (about 4 per minute on the free tier), or accept that beyond that VIGIL reuses the previous VirusTotal data and marks it as carried over.

Schedule it:

```bash
# Linux/macOS (cron): every hour
0 * * * * cd /path/to/vigil && .venv/bin/python -m app.rescan --hours 24 --limit 4

# Windows (Task Scheduler): hourly
schtasks /create /sc hourly /tn "VIGIL rescan" /tr "cmd /c cd /d C:\path\to\vigil && .venv\Scripts\python -m app.rescan --hours 24 --limit 4"
```

### Backups

```bash
python -m app.backup
```

Writes a timestamped copy of the database to `backups/` and keeps the newest 14. It is safe to run while VIGIL is running. Copy `backups/` to another drive or a private cloud folder for redundancy.

**Restore**: stop VIGIL, then copy a backup file over `data/urlintel.db` and start it again.

### Updating

```bash
git pull
run.bat                          # or ./run.sh   (reinstalls dependencies if they changed)
docker compose up -d --build     # Docker route
```

Your data in `data/` and your `.env` are not touched by updates.

## Deploying for several devices

By default VIGIL listens on `127.0.0.1` and exists only on the machine running it. To use one shared history from several computers you have three options:

| Option | How | Trade-off |
|---|---|---|
| Run on each machine | Clone the repository on each | Free and simple, but each keeps separate history |
| Always-on host | Run the Docker image on a small server, behind HTTPS | One shared history; needs setup and care |
| Private network | Keep it on one PC and reach it over a private mesh VPN such as Tailscale | No public exposure; the PC must be on |

Checklist before exposing it beyond your own PC:

- Set `API_KEYS` to a long random value.
- Put it behind HTTPS (a reverse proxy) or keep it on a private network. The built-in API key is a single shared secret, not a full login system.
- Use storage that survives restarts for `data/`. Many free hosting tiers wipe files on restart.
- Check your employer's policy before using personal API keys or sending work-related URLs to third-party services from a work device.

## Project structure

```
.
├── README.md
├── LICENSE                   MIT
├── PROJECT_CONTEXT.md        short briefing to paste into a new chat to resume work
├── images/banner.svg           README banner
├── .env.example              copy to .env and fill in
├── requirements.txt
├── Dockerfile / docker-compose.yml
├── run.bat / run.sh          start without Docker
├── app/
│   ├── main.py               API routes
│   ├── service.py            scan, store, compare, rescan, export, graph
│   ├── verdict.py            the rules that merge sources into one verdict
│   ├── normalize.py          URL cleaning, refang / defang
│   ├── db.py, config.py
│   ├── report.py             PDF report
│   ├── export_xlsx.py        colour-coded Excel export
│   ├── rescan.py, backup.py  command-line tools
│   ├── sources/              one file per intelligence source
│   │   ├── urlhaus.py  threatfox.py  virustotal.py
│   │   └── greynoise.py  abuseipdb.py
│   └── static/index.html     the web page
├── tests/test_core.py        offline unit tests
├── data/                     SQLite database (git-ignored)
└── backups/                  database backups (git-ignored)
```

The database file is `data/urlintel.db`.

## Development guide

### Run the tests

```bash
python -m unittest tests.test_core -v
```

The tests need no internet and no API keys; external services are mocked.

### Tune the verdict rules

Edit `app/verdict.py`. Scores, thresholds, the list of CDN and shared-hosting domains, and URL-shortener domains are all plain Python. Run the tests after every change.

### Add a new intelligence source

1. Create `app/sources/<name>.py` with a `lookup(...)` function that returns a dictionary containing `source` and `status` (for example `listed`, `not_listed`, `found`, `not_found`, `disabled`, `error`, `rate_limited`) plus the fields you want to keep.
2. Add its key to `app/config.py` and `.env.example`.
3. Register it in `gather()` in `app/service.py`.
4. Teach `decide()` in `app/verdict.py` how to use it, and add a test.
5. Show it in `app/static/index.html` (one card) and, if wanted, `app/report.py`.

### Git workflow

```bash
git status                      # confirm .env and data/ are NOT listed
git add .
git commit -m "Describe the change"
git push
```

## Security, privacy and responsible use

- **VIGIL never visits the URLs.** It sends them as text to the intelligence services and stores the answers.
- **Submitting URLs to third parties reveals them.** By default, URLs unknown to VirusTotal are not submitted (`VT_SUBMIT_UNKNOWN=false`). Do not enable it for sensitive or internal URLs.
- **Treat API keys as secrets.** Keep them in `.env`, never in the repository. If a key leaks, rotate it at the provider.
- **Defanged display.** The UI, PDF and Excel export show URLs defanged so nobody clicks them by accident. The API returns the real URL in `url` and the defanged form in `url_defanged`.
- **Local by default.** The server binds to `127.0.0.1`. See [Deploying for several devices](#deploying-for-several-devices) before changing that.
- **Respect provider terms.** Free tiers are usually for non-commercial use and often restrict redistribution. Keep stored data private unless the terms allow otherwise.
- **Verdicts are decision aids, not proof.** Verify before blocking or taking action, especially for `possible_false_positive`, CDN-hosted URLs and low-score results.

## Limitations

- Verdicts are rule-based and depend on third-party data that can be late, incomplete or wrong.
- VirusTotal's free tier is slow (about 4 requests per minute). Large batch rescans will reuse earlier VirusTotal data past the quota.
- GreyNoise and AbuseIPDB are used only for URLs whose host is a public IP address. VIGIL deliberately does not resolve domains.
- VirusTotal's own graph visualisation is a paid feature. VIGIL's graph is built from your stored scans and shows links between URLs you have already looked up.
- Single shared API key, single user, SQLite storage. This is designed for personal or small-team research, not a large multi-user service.
- Source field names were written from provider documentation. If a provider changes its API, a panel may show an error until the matching file in `app/sources/` is updated.

## Troubleshooting

| Symptom | What to try |
|---|---|
| A source panel shows "not configured" | Add its key to `.env` and restart VIGIL |
| A source panel shows "error" | Read the note on the panel. "rejected the key" means a wrong or expired key; otherwise send the note and that source's file for a fix |
| "VirusTotal free-tier limit reached" | Wait a minute and rescan. Stored results do not use quota |
| `python` is not recognised (Windows) | Reinstall Python and tick "Add Python to PATH" |
| Page does not open | Confirm the terminal window is still running and use `http://127.0.0.1:8000` |
| `401 Missing or invalid X-API-Key` | `API_KEYS` is set; enter the key in the box at the top right of the page, or send the header |
| `git status` lists `.env` | Stop. Run `git rm --cached .env` and check `.gitignore` before committing |
| Docker is slow or conflicts with your VM software | Use Option A (`run.bat` / `run.sh`) instead |

## Roadmap and future scope

### Next (daily-use improvements)

- Bulk scan: paste a list or upload a CSV
- Notes, tags and manual verdict overrides per URL (for example "confirmed false positive")
- Alerts to Telegram, Discord or Slack when a verdict changes
- IOC extractor: paste an email or report, pull out all URLs, scan them
- Rescan queue that waits for VirusTotal quota instead of reusing old data

### More intelligence (URL-level)

- OpenPhish and PhishTank (phishing confirmation)
- Google Safe Browsing
- urlscan.io (existing public scan verdicts and redirect chains)
- AlienVault OTX (campaign context)
- Optional VirusTotal relationships (contacted domains, redirect chain) where the API key allows
- Offline typosquat and homoglyph checks on the domain string
- Learning from your true-positive and false-positive marks to tune rules

### Sharing and workflows

- STIX 2.1 and MISP JSON export, plain blocklist export
- Ready-made Grafana dashboard
- n8n, TheHive/Cortex and OpenCTI connectors
- Browser extension: right-click a link and check it in VIGIL
- Hosted deployment with proper authentication

### Possible later, if you want it

- Sample and hash lookups (for example MalwareBazaar) as a separate module. This is intentionally out of scope today.

## Credits

Built by **Pratyush Nair** with **Claude (Anthropic)**.

Data and services: abuse.ch (URLhaus, ThreatFox), VirusTotal, GreyNoise, AbuseIPDB. Built with FastAPI, SQLite, ReportLab and openpyxl.

**License:** [MIT](LICENSE).
