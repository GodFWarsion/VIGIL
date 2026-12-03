#!/usr/bin/env bash
# Starts URL Intel without Docker (Linux / macOS). Needs Python 3.10+.
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
echo "Open http://127.0.0.1:8000   (Ctrl+C to stop)"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
