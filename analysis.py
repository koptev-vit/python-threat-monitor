"""Разбор Suricata и оценка риска."""

import ipaddress
import json
import logging
import math
import re
from collections import Counter, defaultdict

import pandas as pd

LOG = logging.getLogger(__name__)
LEVELS = ("низкий", "средний", "высокий", "критический")
CVE_PATTERN = re.compile(
    r"\bCVE[-_]\d{4}[-_]\d{4,}\b", re.IGNORECASE | re.ASCII
)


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


def normalized_ip(value):
    """Проверяет адрес и приводит его к стандартной записи."""
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    return None


def alert_cves(alert):
    """Выделяет уникальные CVE из сигнатуры и метаданных алерта."""
    metadata = alert.get("metadata")
    values = metadata.get("cve", []) if isinstance(metadata, dict) else []
    if not isinstance(values, list):
        values = [values]
    return tuple(
        sorted(
            {
                match.upper().replace("_", "-")
                for value in [alert.get("signature"), *values]
                if isinstance(value, str)
                for match in CVE_PATTERN.findall(value)
            }
        )
    )


def summarize_events(events, dns_window, evidence=None):
    """Считает DNS и алерты, при необходимости группирует их по связи."""
    dns_rows = []
    alerts = Counter()
    cves = Counter()
    groups = Counter()
    checksums = Counter()
    for event in events:
        ip = normalized_ip(event.get("src_ip"))
        if event.get("event_type") == "alert":
            alert = event.get("alert")
            if not isinstance(alert, dict):
                continue
            signature = str(alert.get("signature") or "Без сигнатуры")
            if re.fullmatch(r"SURICATA .+ invalid checksum", signature, re.I):
                checksums[signature] += 1
                continue
            ids = alert_cves(alert)
            cves.update(ids)
            if ip:
                alerts[ip] += 1
            if evidence is not None:
                dest = normalized_ip(event.get("dest_ip"))
                severity = alert.get("severity")
                if type(severity) is not int or severity < 1:
                    severity = None
                groups[ip, dest, signature, severity, ids] += 1
            continue
        if not ip:
            continue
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
    if evidence is not None:
        evidence["checksum_alerts"] = dict(checksums)
        evidence["groups"] = [
            dict(
                src_ip=src,
                dest_ip=dest,
                signature=sig,
                severity=priority,
                cves=ids,
                count=count,
            )
            for (src, dest, sig, priority, ids), count in groups.most_common()
        ]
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
    dns,
    alerts,
    cves,
    reputation,
    cvss_scores,
    dns_threshold,
    cvss_threshold,
    evidence=None,
):
    """Связывает события по IP и CVE и объясняет вклад каждого фактора."""
    by_ip = defaultdict(list)
    by_cve = defaultdict(list)
    for group in (evidence or {}).get("groups", []):
        src = group["src_ip"]
        detail = {
            **group,
            "cves": {key: cvss_scores.get(key) for key in group["cves"]},
            "virustotal": reputation.get(src),
        }
        by_ip[src].append(detail)
        for key in group["cves"]:
            by_cve[key].append(detail)

    findings = []
    for ip in sorted(set(dns) | set(alerts)):
        peak, count = dns.get(ip, 0), alerts.get(ip, 0)
        verdict = reputation.get(ip) or {}
        malicious = verdict.get("malicious")
        suspicious = verdict.get("suspicious")
        if (
            peak < dns_threshold
            and not count
            and not (malicious or suspicious)
        ):
            continue
        details = by_ip[ip]
        scores = [
            value
            for row in details
            for value in row["cves"].values()
            if value is not None and value >= cvss_threshold
        ]
        cvss = max(scores, default=None)
        factors = {
            "dns": 45 * min(peak / (2 * dns_threshold), 1),
            "virustotal": min(
                55, 10 * (malicious or 0) + 5 * (suspicious or 0)
            ),
            "cvss": 3 * (cvss or 0),
        }
        findings.append(
            make_finding(
                "ip",
                ip,
                count,
                details,
                factors,
                cvss,
                peak,
                malicious,
                suspicious,
            )
        )
    for cve, count in sorted(cves.items()):
        cvss = cvss_scores.get(cve)
        if cvss is None or cvss < cvss_threshold:
            continue
        findings.append(
            make_finding(
                "cve", cve, count, by_cve[cve], {"cvss": 7.5 * cvss}, cvss
            )
        )
    return sorted(
        findings, key=lambda row: (-row["risk_score"], row["indicator"])
    )


def make_finding(
    kind,
    indicator,
    count,
    details,
    factors,
    cvss,
    peak=None,
    malicious=None,
    suspicious=None,
):
    """Рассчитывает риск по числу событий, приоритету и данным API."""
    priority = min(
        (row["severity"] for row in details if row["severity"]), default=None
    )
    factors["alerts"] = min(45, 5 * math.log2(count + 1))
    factors["severity"] = {1: 20, 2: 10, 3: 5}.get(priority, 0)
    points = {key: round(value, 1) for key, value in factors.items()}
    score = round(min(100, sum(points.values())), 1)
    reasons = {
        "dns": "Пик DNS",
        "alerts": "Число алертов",
        "severity": "Приоритет Suricata",
        "virustotal": "VirusTotal",
        "cvss": "CVSS",
    }
    reason = ", ".join(
        f"{reasons[key]} +{value:g}" for key, value in points.items() if value
    )
    if sum(points.values()) > 100:
        reason += " (максимум 100)"
    return dict(
        type=kind,
        indicator=indicator,
        alerts=count,
        dns_peak=peak,
        vt_malicious=malicious,
        vt_suspicious=suspicious,
        cvss=cvss,
        severity=priority,
        evidence=details,
        risk_score=score,
        risk_level=risk_level(score),
        risk_factors=points,
        reason=reason,
    )
