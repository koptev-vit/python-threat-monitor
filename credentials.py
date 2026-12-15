"""Настройки доступа к внешним сервисам."""

import os
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent
SECRET_KEYS = (
    "virustotal_api_key",
    "vulners_api_key",
    "telegram_bot_token",
    "telegram_chat_id",
)


def load_credentials(legacy=None):
    """Читает параметры доступа из окружения, .env или старого JSON."""
    legacy = legacy or {}
    values = dotenv_values(ROOT / ".env", interpolate=False)
    credentials = {}
    for key in SECRET_KEYS:
        name = key.upper()
        fallback = values.get(name, legacy.get(key, ""))
        credentials[key] = os.getenv(name, fallback) or ""
    return credentials
