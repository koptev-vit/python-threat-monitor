"""Проверка Telegram и поиск chat_id без изменения настроек бота."""

import json
from pathlib import Path

import requests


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
            raise SystemExit("Проверьте токен бота в config.json.")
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
    try:
        config = json.loads(
            Path(__file__).with_name("config.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        raise SystemExit(
            "Не удалось прочитать config.json рядом со скриптом."
        ) from None
    token = config.get("telegram_bot_token")
    if not isinstance(token, str) or not token.strip():
        raise SystemExit("Заполните telegram_bot_token в config.json.")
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
        print(f'{name} → "telegram_chat_id": "{chat_id}"')


if __name__ == "__main__":
    main()
