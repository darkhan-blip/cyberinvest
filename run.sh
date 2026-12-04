#!/usr/bin/env sh
# Запуск на Linux/macOS: ./run.sh   → http://localhost:8000
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv
  ./.venv/bin/python -m pip install -r requirements.txt
fi
[ -f .env ] || cp .env.example .env
exec ./.venv/bin/python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
