"""Конфигурация приложения. Все секреты читаются только из окружения / .env."""
from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"
DEMO_DIR = BACKEND_DIR / "demo_data"
DATA_DIR = ROOT_DIR / "data"

if load_dotenv:
    load_dotenv(ROOT_DIR / ".env")


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


class Settings:
    # --- LLM ---
    anthropic_model: str = os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5")
    llm_effort: str = os.getenv("LLM_EFFORT", "low")
    llm_timeout: float = _float("LLM_TIMEOUT", 45.0)
    llm_enabled: bool = _bool("LLM_ENABLED", True)
    llm_temperature: float = _float("LLM_TEMPERATURE", 0.2)
    llm_cache: bool = _bool("LLM_CACHE", True)          # кэш ответов модели: повторный прогон демо без расхода квоты
    llm_max_wait: int = _int("LLM_MAX_WAIT", 20)         # сколько ждать при лимите запросов бесплатного тарифа
    agent_max_steps: int = _int("AGENT_MAX_STEPS", 8)    # бюджет шагов агента на одну сессию
    # цепочка бесплатных моделей Gemini: при лимите/перегрузке берётся следующая
    # все живые прогоны идут на gemini-3.5-flash-lite (высокий бесплатный лимит); остальные — запасные
    gemini_models: list = ["gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-flash-latest"]
    gemini_thinking: str = os.getenv("GEMINI_THINKING", "low")

    # --- Blockchain APIs ---
    tronscan_api_key: str = os.getenv("TRONSCAN_API_KEY", "")
    etherscan_api_key: str = os.getenv("ETHERSCAN_API_KEY", "")
    chain_api_timeout: float = _float("CHAIN_API_TIMEOUT", 8.0)
    cache_ttl_seconds: int = _int("CACHE_TTL_SECONDS", 6 * 3600)

    # --- Limits (защита от зависаний) ---
    max_upload_mb: int = _int("MAX_UPLOAD_MB", 20)
    max_files: int = _int("MAX_FILES", 50)
    max_lines: int = _int("MAX_LINES", 200_000)
    max_hops: int = _int("MAX_HOPS", 4)
    max_nodes: int = _int("MAX_NODES", 250)
    max_tx_per_address: int = _int("MAX_TX_PER_ADDRESS", 60)

    # --- Demo ---
    step_delay: float = _float("DEMO_STEP_DELAY", 0.25)

    db_path: Path = Path(os.getenv("DB_PATH", str(DATA_DIR / "cases.sqlite3")))


settings = Settings()
DATA_DIR.mkdir(parents=True, exist_ok=True)
