# Roadmap (tick boxes as you go; each item fits in one chat)

How to continue in a new chat: paste `PROJECT_CONTEXT.md`, then the ONE file you're changing, then the item below.
Always paste exact error text.

## Done
- [x] v0.2 live test passed (3 sources, PDF/CSV/JSON)
- [x] v0.3: GreyNoise, AbuseIPDB, benign label, themes, Excel export, relationship graph, search

## Phase 1: verify v0.3 (do first)
- [ ] Add GreyNoise + AbuseIPDB keys to .env, scan a bare-IP URL, confirm both panels fill (else paste the note + source file to Claude)
- [ ] 1. Get keys, run it (`run.bat`/`run.sh`), scan a known-bad URL from the URLhaus recent page and a clean one (example.com)
- [ ] 2. If a source shows "error", paste the note + the matching file (`app/sources/<name>.py`) to Claude to fix field names
- [ ] 3. Push to a private GitHub repo (README has the commands)
- [ ] 4. Run `python -m unittest tests.test_core -v` to confirm tests pass on your machine

## Phase 2: daily use
- [ ] Schedule `python -m app.rescan` and `python -m app.backup` (Task Scheduler/cron)
- [ ] Bulk scan: paste a list of URLs / upload CSV (new endpoint + textarea)
- [ ] Notes and tags per URL ("campaign X", "false positive confirmed"), and a manual verdict override
- [ ] Alerts when a verdict changes: Telegram/Discord/Slack webhook
- [ ] IOC extractor: paste an email/report text, pull out all URLs, scan them

## Phase 3: more intelligence (URL-level only)
- [ ] Optional VirusTotal relationships (contacted domains, redirect chain) if your key allows it; some are premium-only
- [ ] OpenPhish / PhishTank feeds (phishing confirmation)
- [ ] Google Safe Browsing (free key; fast phishing/malware check)
- [ ] urlscan.io search for existing public scans (verdict + redirect chain, no hosting data needed)
- [ ] AlienVault OTX URL/domain pulses (campaign context)
- [ ] Redirect/shortener chain from VirusTotal `final_url`, flag chains across domains
- [ ] Typosquat/homoglyph and brand-keyword checks on the domain string (offline, no API)
- [ ] Learn from feedback: count your own TP/FP marks per rule and tune `verdict.py`

## Phase 4: sharing and workflows
- [ ] Export STIX 2.1 / MISP JSON, plain blocklist (one URL per line)
- [ ] Grafana dashboard (Infinity data source on `/v1/urls`, `/v1/stats`)
- [ ] n8n / TheHive+Cortex analyzer / OpenCTI connector calling `/v1/url`
- [ ] Browser extension: right-click a link, "check in URL Intel"
- [ ] Hosted deployment (small VPS or Railway/Render) with API keys, once you trust it

## Later, if you want samples
- [ ] MalwareBazaar / hash lookups as a separate module (kept out on purpose for now)
