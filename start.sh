#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
.venv/bin/python -c 'import fastapi,uvicorn,boto3,cryptography' 2>/dev/null || .venv/bin/pip install -r requirements.txt
exec .venv/bin/python -m uvicorn r2manager.app:app --host 127.0.0.1 --port "${R2_PORT:-8765}"
