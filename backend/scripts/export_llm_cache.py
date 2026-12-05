"""Выгружает записанные ответы модели (кэш демо-прогонов) из локальной БД в backend/demo_data/llm_cache.json.

На свежем сервере (деплой) этот файл подгружается в кэш при старте, и демо-кейсы воспроизводятся
за секунды без расхода бесплатной квоты Gemini. Запуск: python backend/scripts/export_llm_cache.py"""
import json
import sqlite3
import sys
sys.stdout.reconfigure(encoding="utf-8")
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.config import settings  # noqa: E402

out = ROOT / "backend" / "demo_data" / "llm_cache.json"
con = sqlite3.connect(settings.db_path)
rows = {k: [v, t] for k, v, t in con.execute(
    "SELECT key, value, created_at FROM api_cache WHERE key LIKE 'llm:%' ORDER BY key")}
out.write_text(json.dumps(rows, ensure_ascii=False, indent=0), encoding="utf-8")
print(f"{len(rows)} записей → {out.relative_to(ROOT)} ({out.stat().st_size // 1024} КБ)")
