"""Автоматизированный мониторинг угроз. Запуск: python monitor.py --demo."""

import argparse
import ipaddress
import json
import logging
import math
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from dotenv import dotenv_values
from matplotlib import pyplot as plt
from matplotlib.ticker import MaxNLocator

from analysis import LEVELS, analyze, read_suricata, summarize_events
from integrations import request_json, send_telegram, vt_stats, vulners_scores

plt.switch_backend("Agg")

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger(__name__)
SECRET_KEYS = (
    "virustotal_api_key",
    "vulners_api_key",
    "telegram_bot_token",
    "telegram_chat_id",
)


def load_credentials():
    """Загружает параметры доступа из окружения и файла .env."""
    values = dotenv_values(ROOT / ".env", interpolate=False)
    credentials = {}
    for key in SECRET_KEYS:
        name = key.upper()
        credentials[key] = os.getenv(name, values.get(name)) or ""
    return credentials


def load_settings():
    """Проверяет настройки из JSON, окружения и командной строки."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--demo", action="store_true", help="Офлайн-пример без отправки данных"
    )
    parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Выполнить анализ без отправки в Telegram",
    )
    parser.add_argument("--config", type=Path, help="Путь к файлу настроек")
    parser.add_argument(
        "--logs", type=Path, help="Путь к журналу Suricata EVE"
    )
    parser.add_argument("--output", type=Path, help="Каталог результатов")
    parser.add_argument(
        "--format", choices=("json", "csv"), help="Формат отчёта"
    )
    parser.add_argument(
        "--cvss-threshold", type=float, help="Минимальный CVSS, от 0 до 10"
    )
    args = parser.parse_args()
    defaults_path = ROOT / "config.example.json"
    try:
        settings = json.loads(defaults_path.read_text(encoding="utf-8"))
        config_path = args.config or ROOT / "config.json"
        if args.config or (config_path.is_file() and not args.demo):
            overrides = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(overrides, dict) or set(overrides) - set(
                settings
            ):
                parser.error(
                    "В конфигурации ожидается объект с ключами "
                    "из config.example.json"
                )
            settings.update(overrides)
    except (OSError, ValueError):
        parser.error("Не удалось прочитать конфигурацию JSON")
    if args.demo:
        settings.update(dict.fromkeys(SECRET_KEYS, ""))
    else:
        settings.update(load_credentials())
    for option in ("logs", "output", "format", "cvss_threshold"):
        value = getattr(args, option)
        if value is not None:
            settings[option] = str(value) if isinstance(value, Path) else value
    for name in ("dns_threshold", "dns_window", "vt_max_requests"):
        if type(settings[name]) is not int or settings[name] <= 0:
            parser.error("{}: требуется целое число больше нуля".format(name))
    for name in ("timeout", "cvss_threshold"):
        if type(settings[name]) not in (int, float) or not math.isfinite(
            settings[name]
        ):
            parser.error("{}: требуется конечное число".format(name))
    if settings["timeout"] <= 0 or not 0 <= settings["cvss_threshold"] <= 10:
        parser.error(
            "timeout должен быть больше нуля, а cvss_threshold — от 0 до 10"
        )
    for name in (
        "logs",
        "output",
        *SECRET_KEYS,
    ):
        if not isinstance(settings[name], str):
            parser.error("{}: требуется строка".format(name))
    if settings["format"] not in ("json", "csv"):
        parser.error("format должен быть json или csv")
    if args.demo and args.logs is None and args.config is None:
        settings["logs"] = str(ROOT / "data/eve.jsonl")
    if (
        not args.demo
        and args.logs is None
        and args.config is None
        and not config_path.is_file()
    ):
        parser.error(
            "Укажите --logs, настройте config.json или запустите --demo"
        )
    settings["no_notify"] = args.no_notify
    return args.demo, settings


def collect_reputation(dns, alerts, cves, settings, demo):
    """Сопоставляет IP и CVE с данными API или учебными примерами."""
    if demo:
        fixture = json.loads(
            (ROOT / "data/api_examples.json").read_text(encoding="utf-8")
        )
        reputation = {
            ip: vt_stats(payload)
            for ip, payload in fixture["virustotal"].items()
            if ip in dns or ip in alerts
        }
        scores = vulners_scores(fixture["vulners"], cves)
        return (
            reputation,
            scores,
            {
                "virustotal": {"status": "demo", "matched": len(reputation)},
                "vulners": {"status": "demo", "matched": len(scores)},
            },
        )

    reputation, scores = {}, {}
    vt_status = Counter()
    vt_key = settings["virustotal_api_key"]
    if vt_key:
        candidates = [
            ip
            for ip in set(dns) | set(alerts)
            if ipaddress.ip_address(ip).is_global
            and not ipaddress.ip_address(ip).is_multicast
            and (alerts.get(ip) or dns.get(ip, 0) >= settings["dns_threshold"])
        ]
        candidates.sort(
            key=lambda ip: (-alerts.get(ip, 0), -dns.get(ip, 0), ip)
        )
        for ip in candidates[: settings["vt_max_requests"]]:
            payload, status = request_json(
                "GET",
                "https://www.virustotal.com/api/v3/ip_addresses/" + ip,
                "VirusTotal",
                settings["timeout"],
                headers={"x-apikey": vt_key},
            )
            if payload is not None:
                stats = vt_stats(payload)
                if stats is not None:
                    reputation[ip] = stats
                else:
                    status = "invalid_response"
                    LOG.warning(
                        "VirusTotal: отсутствует статистика для %s", ip
                    )
            vt_status[status] += 1
            if status in (
                "rate_limited",
                "timeout",
                "network_error",
                "http_401",
                "http_403",
            ):
                break
        vt_result = {
            "status": "queried" if vt_status else "no_candidates",
            "responses": dict(vt_status),
            "candidates": len(candidates),
            "matched": len(reputation),
        }
    else:
        vt_result = {"status": "disabled", "matched": 0}
        LOG.info("VirusTotal: ключ API отсутствует")

    vulners_key = settings["vulners_api_key"]
    result = "disabled" if not vulners_key else "no_candidates"
    ids = sorted(cves, key=lambda cve: (-cves[cve], cve))[:100]
    if vulners_key and ids:
        payload, result = request_json(
            "POST",
            "https://vulners.com/api/v3/search/id",
            "Vulners",
            settings["timeout"],
            headers={"X-Api-Key": vulners_key},
            json={"id": ids, "fields": ["cvss", "cvss3", "metrics"]},
        )
        if payload is not None:
            scores = vulners_scores(payload, ids)
            if scores is None:
                scores, result = {}, "invalid_response"
                LOG.warning("Vulners: ответ не содержит документов")
    return (
        reputation,
        scores,
        {
            "virustotal": vt_result,
            "vulners": {
                "status": result,
                "matched": len(scores),
                "candidates": len(cves),
            },
        },
    )


def react(findings, settings, demo):
    """Выбирает реакцию по уровню риска и записывает её результат."""
    for finding in findings:
        level = finding["risk_level"]
        message = "{}: {} ({} из 100)".format(
            level.capitalize(), finding["indicator"], finding["risk_score"]
        )
        message += " — " + finding["reason"]
        finding["block_simulated"] = (
            level == LEVELS[3] and finding["type"] == "ip"
        )
        finding["notification"] = "not_required"
        if finding["block_simulated"]:
            LOG.warning("Имитация блокировки IP %s", finding["indicator"])
        if level in LEVELS[2:]:
            LOG.warning("%s", message)
            if demo:
                LOG.info("Имитация уведомления Telegram: %s", message)
                finding["notification"] = "simulated"
            elif settings.get("no_notify"):
                finding["notification"] = "disabled"
            elif (
                settings["telegram_bot_token"] and settings["telegram_chat_id"]
            ):
                finding["notification"] = send_telegram(
                    settings["telegram_bot_token"],
                    settings["telegram_chat_id"],
                    message,
                    settings["timeout"],
                )
            else:
                finding["notification"] = "not_configured"
                LOG.warning("Telegram: задайте токен и chat_id для отправки")
        elif level == LEVELS[1]:
            LOG.info("%s", message)
        else:
            LOG.debug("%s", message)


def save_charts(findings, output):
    """Сохраняет графики риска по IP и числа угроз по уровням."""
    ips = [row for row in findings if row["type"] == "ip"][:5]
    fig, axis = plt.subplots(figsize=(8, 4))
    axis.set(
        title="Топ-5 подозрительных IP по оценке риска",
        xlabel="Оценка риска",
        xlim=(0, 100),
    )
    if ips:
        bars = axis.barh(
            [row["indicator"] for row in ips],
            [row["risk_score"] for row in ips],
            color="#326FA8",
        )
        axis.invert_yaxis()
        for bar, row in zip(bars, ips):
            score = row["risk_score"]
            axis.text(
                min(score + 2, 98),
                bar.get_y() + bar.get_height() / 2,
                str(score),
                va="center",
                ha="right" if score > 94 else "left",
                color="white" if score > 94 else "#183953",
            )
    else:
        axis.text(
            0.5,
            0.5,
            "Подозрительные IP не обнаружены",
            ha="center",
            transform=axis.transAxes,
        )
    axis.grid(axis="x", alpha=0.2)
    fig.savefig(output / "top_ips.png", dpi=150, bbox_inches="tight")
    plt.close(fig)

    counts = Counter(row["risk_level"] for row in findings)
    fig, axis = plt.subplots(figsize=(8, 4))
    axis.set(
        title="Распределение угроз по уровням риска", ylabel="Количество угроз"
    )
    axis.set_ylim(0, max(counts.values(), default=0) + 1)
    axis.yaxis.set_major_locator(MaxNLocator(integer=True))
    bars = axis.bar(
        LEVELS,
        [counts[level] for level in LEVELS],
        color=["#559575", "#C79A28", "#C76B37", "#A63849"],
    )
    axis.bar_label(bars, padding=3)
    fig.savefig(output / "risk_levels.png", dpi=150, bbox_inches="tight")
    plt.close(fig)


def main():
    """Запускает анализ, реагирование и сохранение результатов."""
    demo, settings = load_settings()
    output = Path(settings["output"])
    try:
        output.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(
            output / "monitor.log", encoding="utf-8"
        )
    except OSError as error:
        raise SystemExit(
            "Не удалось открыть каталог результатов: {}".format(error.strerror)
        )
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    logging.basicConfig(
        level=logging.INFO,
        handlers=[console, file_handler],
        format="%(asctime)s %(levelname)s %(message)s",
    )
    LOG.setLevel(logging.DEBUG)
    logging.getLogger("analysis").setLevel(logging.INFO)
    events, log_status = read_suricata(Path(settings["logs"]))
    evidence = {}
    dns, alerts, cves = summarize_events(
        events, settings["dns_window"], evidence
    )
    log_status["checksum_alerts"] = evidence["checksum_alerts"]
    log_status["excluded_checksums"] = sum(
        evidence["checksum_alerts"].values()
    )
    LOG.info(
        "Исключено алертов контрольной суммы: %d",
        log_status["excluded_checksums"],
    )
    reputation, cvss_scores, sources = collect_reputation(
        dns, alerts, cves, settings, demo
    )
    sources["suricata"] = log_status
    findings = analyze(
        dns,
        alerts,
        cves,
        reputation,
        cvss_scores,
        settings["dns_threshold"],
        settings["cvss_threshold"],
        evidence,
    )
    react(findings, settings, demo)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "mode": "demo" if demo else "live",
        "sources": sources,
        "thresholds": {
            name: settings[name]
            for name in ("dns_threshold", "dns_window", "cvss_threshold")
        },
        "finding_count": len(findings),
        "findings": findings,
    }
    destination = output / ("report." + settings["format"])
    try:
        if settings["format"] == "json":
            destination.write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        else:
            columns = [
                "type",
                "indicator",
                "dns_peak",
                "alerts",
                "vt_malicious",
                "vt_suspicious",
                "cvss",
                "severity",
                "reason",
                "risk_factors",
                "evidence",
                "risk_score",
                "risk_level",
                "block_simulated",
                "notification",
            ]
            table = pd.DataFrame(findings, columns=columns, dtype=object)
            for column in ("risk_factors", "evidence"):
                table[column] = table[column].map(
                    lambda value: json.dumps(value, ensure_ascii=False)
                )
            table.to_csv(destination, index=False, encoding="utf-8-sig")
            metadata = {
                key: value
                for key, value in report.items()
                if key != "findings"
            }
            (output / "report_metadata.json").write_text(
                json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        save_charts(findings, output)
    except OSError as error:
        raise SystemExit(
            "Не удалось сохранить результат: {}".format(error.strerror)
        )
    LOG.info("Угроз: %d. Отчёт и графики: %s", len(findings), output)


if __name__ == "__main__":
    main()
