"""Чтение ответов API и отправка уведомлений."""

import logging
import math

import requests

LOG = logging.getLogger(__name__)


def request_json(method, url, service, timeout, **kwargs):
    """Выполняет HTTP-запрос и возвращает ответ JSON и статус."""
    try:
        response = requests.request(
            method, url, timeout=timeout, allow_redirects=False, **kwargs
        )
    except requests.Timeout:
        LOG.warning("%s: истекло время ожидания", service)
        return None, "timeout"
    except requests.RequestException:
        LOG.warning("%s: ошибка сети", service)
        return None, "network_error"
    if response.status_code == 429:
        LOG.warning("%s: исчерпан лимит запросов (HTTP 429)", service)
        return None, "rate_limited"
    if not 200 <= response.status_code < 300:
        LOG.warning("%s: HTTP %d", service, response.status_code)
        return None, "http_{}".format(response.status_code)
    try:
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("ожидался JSON-объект")
    except ValueError:
        LOG.warning("%s: некорректный JSON", service)
        return None, "invalid_response"
    return data, "ok"


def vt_stats(payload):
    """Проверяет и извлекает счётчики вердиктов VirusTotal."""
    try:
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        values = {key: stats[key] for key in ("malicious", "suspicious")}
        if any(
            type(value) is not int or value < 0 for value in values.values()
        ):
            return None
        return values
    except (KeyError, TypeError):
        return None


def vulners_scores(payload, ids):
    """Извлекает оценки CVSS для заданных CVE, отдавая приоритет v3."""
    documents = payload.get("data")
    documents = (
        documents.get("documents") if isinstance(documents, dict) else None
    )
    if payload.get("result") != "OK" or not isinstance(documents, dict):
        return None
    scores = {}
    for cve in ids:
        bulletin = documents.get(cve) or documents.get("CVELIST:" + cve)
        if not isinstance(bulletin, dict):
            continue
        score = bulletin_score(bulletin)
        if score is not None:
            scores[cve] = score
    return scores


def bulletin_score(bulletin):
    """Ищет CVSS v3 в сводке и метриках поставщиков бюллетеня."""
    metrics = bulletin.get("metrics")
    paths = [
        ("cvss3", key, "baseScore") for key in ("cvssV31", "cvssV3", "cvssV30")
    ]
    if isinstance(metrics, dict):
        paths.extend(
            ("metrics", source, version, "baseScore")
            for version in ("cvss31", "cvss30", "cvss3")
            for source in metrics
        )
    summary = bulletin.get("cvss")
    if isinstance(summary, dict) and summary.get("version") != "NONE":
        paths.append(("cvss", "score"))
    for path in paths:
        value = bulletin
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        if (
            type(value) in (float, int)
            and math.isfinite(value)
            and 0 <= value <= 10
        ):
            return value
    return None


def send_telegram(token, chat_id, message, timeout):
    """Отправляет уведомление в Telegram и возвращает статус отправки."""
    payload, status = request_json(
        "POST",
        "https://api.telegram.org/bot{}/sendMessage".format(token),
        "Telegram",
        timeout,
        json={"chat_id": chat_id, "text": message},
    )
    if payload is None:
        return status
    if payload.get("ok") is True:
        return "sent"
    LOG.warning("Telegram: сообщение отклонено API")
    return "rejected"
