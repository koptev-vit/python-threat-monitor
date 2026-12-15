"""Разбор Suricata и оценка риска."""

import ipaddress
import json
import logging
import re
from collections import Counter

import pandas as pd

LOG = logging.getLogger(__name__)
LEVELS = ("низкий", "средний", "высокий", "критический")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE | re.ASCII)


def read_suricata(path):
    """Читает события EVE и возвращает статистику ошибок чтения."""
    events = []
    skipped = 0
    try:
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line.decode("utf-8-sig"))
                    if not isinstance(event, dict):
                        raise ValueError("ожидался JSON-объект")
                except ValueError:
                    skipped += 1
                    LOG.warning("Suricata: повреждённая строка %d", number)
                    continue
                events.append(event)
    except OSError as error:
        LOG.warning("Suricata: ошибка чтения %s: %s", path, error.strerror)
        return events, {
            "status": "partial" if events else "unavailable",
            "events": len(events),
            "invalid_lines": skipped,
        }
    return events, {
        "status": "partial"
        if skipped and events
        else "invalid"
        if skipped
        else "ok",
        "events": len(events),
        "invalid_lines": skipped,
    }


def summarize_events(events, dns_window):
    """Считает пики DNS по IP, алерты и упоминания каждой CVE."""
    dns_rows = []
    alerts = Counter()
    cves = Counter()
    for event in events:
        if event.get("event_type") == "alert":
            alert = event.get("alert")
            if isinstance(alert, dict):
                metadata = alert.get("metadata")
                raw_cves = (
                    metadata.get("cve", [])
                    if isinstance(metadata, dict)
                    else []
                )
                raw_cves = (
                    raw_cves if isinstance(raw_cves, list) else [raw_cves]
                )
                candidates = [alert.get("signature")] + raw_cves
                cves.update(
                    {
                        match.upper()
                        for value in candidates
                        if isinstance(value, str)
                        for match in CVE_PATTERN.findall(value)
                    }
                )
        try:
            raw_ip = event.get("src_ip")
            ip = (
                str(ipaddress.ip_address(raw_ip))
                if isinstance(raw_ip, str)
                else None
            )
        except ValueError:
            continue
        if ip is None:
            continue
        if event.get("event_type") == "alert":
            alerts[ip] += 1
        dns = event.get("dns")
        if (
            event.get("event_type") == "dns"
            and isinstance(dns, dict)
            and (
                dns.get("type") == "query"
                or (dns.get("type") == "request" and dns.get("qr") is not True)
                or (dns.get("type") is None and dns.get("qr") is False)
            )
        ):
            stamp = event.get("timestamp")
            if isinstance(stamp, str):
                parsed = pd.to_datetime(stamp, utc=True, errors="coerce")
                if pd.notna(parsed):
                    dns_rows.append((ip, parsed))
                else:
                    LOG.warning(
                        "Suricata: некорректное время DNS-запроса для %s", ip
                    )
    if not dns_rows:
        return {}, alerts, cves
    frame = pd.DataFrame(dns_rows, columns=["ip", "timestamp"])
    frame["window"] = frame["timestamp"].dt.floor(
        pd.Timedelta(seconds=dns_window)
    )
    peak = frame.groupby(["ip", "window"]).size().groupby(level="ip").max()
    return peak.to_dict(), alerts, cves


def risk_level(score):
    """Определяет уровень риска по числовой оценке угрозы."""
    if score >= 80:
        return LEVELS[3]
    if score >= 60:
        return LEVELS[2]
    if score >= 30:
        return LEVELS[1]
    return LEVELS[0]


def analyze(
    dns, alerts, cves, reputation, cvss_scores, dns_threshold, cvss_threshold
):
    """Оценивает угрозы по IP и CVE и сортирует их по убыванию риска."""
    findings = []
    for ip in sorted(set(dns) | set(alerts)):
        peak, count = dns.get(ip, 0), alerts.get(ip, 0)
        verdict = reputation.get(ip, {})
        malicious, suspicious = (
            verdict.get("malicious"),
            verdict.get("suspicious"),
        )
        if (
            peak < dns_threshold
            and not count
            and not (malicious or suspicious)
        ):
            continue
        score = round(
            min(
                100,
                45 * min(peak / (2 * dns_threshold), 1)
                + 45 * min(count / 3, 1)
                + min(55, 10 * (malicious or 0) + 5 * (suspicious or 0)),
            ),
            1,
        )
        findings.append(
            dict(
                type="ip",
                indicator=ip,
                dns_peak=peak,
                alerts=count,
                vt_malicious=malicious,
                vt_suspicious=suspicious,
                cvss=None,
                risk_score=score,
                risk_level=risk_level(score),
            )
        )
    for cve, count in sorted(cves.items()):
        cvss = cvss_scores.get(cve)
        if cvss is None or cvss < cvss_threshold:
            continue
        score = round(7.5 * cvss + 25 * min(count / 3, 1), 1)
        findings.append(
            dict(
                type="cve",
                indicator=cve,
                dns_peak=None,
                alerts=count,
                vt_malicious=None,
                vt_suspicious=None,
                cvss=cvss,
                risk_score=score,
                risk_level=risk_level(score),
            )
        )
    return sorted(
        findings, key=lambda row: (-row["risk_score"], row["indicator"])
    )
