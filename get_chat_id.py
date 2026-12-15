"""Проверка Telegram и поиск chat_id без изменения настроек бота."""

import json
from pathlib import Path

import requests

from credentials import load_credentials


def telegram(token, method, wait=0):
    """Вызывает метод Telegram и сообщает об ошибках подключения и API."""
    try:
        response = requests.get(
            f"https://api.telegram.org/bot{token}/{method}",
            params={"timeout": wait} if wait else {},
            timeout=wait + 10,
            allow_redirects=False,
        )
        data = response.json()
    except requests.Timeout:
        raise SystemExit(
            "Telegram не ответил вовремя. Проверьте подключение."
        ) from None
    except requests.RequestException:
        raise SystemExit(
            "Ошибка соединения с api.telegram.org. Проверьте сеть и прокси."
        ) from None
    except ValueError:
        raise SystemExit("Получен некорректный ответ Telegram.") from None
    if not data.get("ok"):
        if response.status_code in (401, 404):
            raise SystemExit("Проверьте TELEGRAM_BOT_TOKEN в .env.")
        if response.status_code == 409:
            raise SystemExit(
                "Конфликт getUpdates. Проверьте другие запущенные "
                "экземпляры бота и webhook."
            )
        raise SystemExit(
            f"Telegram вернул ошибку HTTP {response.status_code}."
        )
    return data["result"]


def main():
    """Проверяет бота и выводит идентификаторы личных чатов."""
    path = Path(__file__).with_name("config.json")
    try:
        legacy = (
            json.loads(path.read_text(encoding="utf-8"))
            if path.is_file()
            else {}
        )
    except (OSError, ValueError):
        raise SystemExit("Не удалось прочитать config.json.") from None
    if not isinstance(legacy, dict):
        raise SystemExit("В config.json ожидается объект JSON.")
    token = load_credentials(legacy)["telegram_bot_token"]
    if not isinstance(token, str) or not token.strip():
        raise SystemExit("Заполните TELEGRAM_BOT_TOKEN в .env.")
    token = token.strip()
    bot = telegram(token, "getMe")
    print(f"Бот: https://t.me/{bot['username']}", flush=True)
    webhook = telegram(token, "getWebhookInfo")
    if webhook.get("url"):
        raise SystemExit(
            "Включён webhook. Возьмите message.chat.id из события "
            "на сервере webhook."
        )
    print("Отправьте боту /start в личном чате. Жду до 30 секунд.", flush=True)
    updates = telegram(token, "getUpdates", wait=30)
    chats = {}
    for update in updates:
        chat = update.get("message", {}).get("chat")
        if chat and chat.get("type") == "private":
            chats[chat["id"]] = chat.get("username")
    if not chats:
        print(
            "Личных сообщений нет. Проверьте имя бота и повторите "
            "запуск после /start."
        )
        print(
            "Если другой процесс читает getUpdates, он мог уже "
            "получить сообщение."
        )
    for chat_id, username in chats.items():
        name = f"@{username}" if username else "Личный чат без username"
        print(f"{name} → TELEGRAM_CHAT_ID={chat_id}")


if __name__ == "__main__":
    main()
