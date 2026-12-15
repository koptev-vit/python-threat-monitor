"""Тесты анализа событий и интеграций с API."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from analysis import analyze, read_suricata, risk_level, summarize_events
from integrations import request_json, vt_stats, vulners_scores


class AnalysisTests(unittest.TestCase):
    """Проверки разбора событий и расчёта риска."""

    def test_dns_counts_requests_per_window_and_ignores_responses(self):
        """Проверяет подсчёт запросов по окнам без учёта DNS-ответов."""

        def event(second, dns):
            """Создаёт событие DNS с заданным временем и полями."""
            return {
                "event_type": "dns",
                "src_ip": "192.0.2.10",
                "timestamp": "2026-12-15T07:00:{:02d}+00:00".format(second),
                "dns": dns,
            }

        dns, _, _ = summarize_events(
            [
                event(0, {"type": "query"}),
                event(1, {"type": "request", "qr": False}),
                event(
                    2,
                    {
                        "type": "response",
                        "queries": [{"rrname": "example.test"}],
                    },
                ),
                event(45, {"type": "query"}),
            ],
            30,
        )
        self.assertEqual(dns, {"192.0.2.10": 2})

    def test_reputation_enrichment_changes_risk_and_preserves_unknown(self):
        """Проверяет влияние репутации IP и обработку пропусков."""
        ip = "192.0.2.10"
        enriched = analyze(
            {ip: 12}, {}, {}, {ip: {"malicious": 4, "suspicious": 1}}, {}, 6, 7
        )
        degraded = analyze({ip: 12}, {}, {}, {}, {}, 6, 7)
        self.assertEqual(enriched[0]["risk_score"], 90)
        self.assertEqual(enriched[0]["risk_level"], "критический")
        self.assertIsNone(degraded[0]["vt_malicious"])
        self.assertEqual(degraded[0]["risk_level"], "средний")

    def test_cve_deduplication_cvss_and_alert_count(self):
        """Проверяет учёт CVE один раз за алерт и фильтрацию по CVSS."""
        cve = "CVE-2023-6549"
        event = {
            "event_type": "alert",
            "src_ip": "192.0.2.1",
            "alert": {
                "signature": "Rule " + cve,
                "metadata": {"cve": [cve.lower()]},
            },
        }
        dns, alerts, cves = summarize_events([event, event], 60)
        self.assertEqual(cves[cve], 2)
        accepted = analyze(dns, alerts, cves, {}, {cve: 8.2}, 6, 7)
        rejected = analyze(dns, alerts, cves, {}, {cve: 8.2}, 6, 9)
        self.assertEqual(accepted[0]["indicator"], cve)
        self.assertEqual(accepted[0]["risk_score"], 69.4)
        self.assertTrue(all(row["type"] == "ip" for row in rejected))

    def test_checksum_exclusion_and_cve_links(self):
        """Отделяет ошибки TCP и проверяет связь IP, сигнатуры и CVE."""
        ip = "192.0.2.1"
        dst = "192.0.2.2"
        event = {
            "event_type": "alert",
            "src_ip": ip,
            "dest_ip": dst,
            "alert": {
                "signature": "Rule",
                "severity": 1,
                "metadata": {"cve": ["CVE_2021_44228"]},
            },
        }
        checksum = dict(
            event, alert={"signature": "SURICATA TCPv4 invalid checksum"}
        )
        evidence = {}
        dns, alerts, cves = summarize_events(
            [checksum] * 10 + [event] * 9, 60, evidence
        )
        self.assertEqual(sum(evidence["checksum_alerts"].values()), 10)
        self.assertEqual(alerts, {ip: 9})
        cve = "CVE-2021-44228"
        self.assertEqual(cves, {cve: 9})
        rows = analyze(dns, alerts, cves, {}, {cve: 10}, 6, 7, evidence)
        self.assertEqual(rows[0]["risk_score"], 100)
        self.assertEqual(rows[1]["risk_score"], 66.6)
        for row in rows:
            detail = row["evidence"][0]
            self.assertEqual((detail["src_ip"], detail["dest_ip"]), (ip, dst))
            self.assertEqual(detail["cves"], {cve: 10})
            self.assertEqual(detail["count"], 9)
            self.assertEqual(row["risk_factors"]["severity"], 20)

    def test_frequency_and_priority(self):
        """Проверяет рост риска с частотой и приоритетом алертов."""
        ip = "192.0.2.1"
        scores = []
        for count, severity in [(7, 3), (115, 3), (115, 1)]:
            event = {
                "event_type": "alert",
                "src_ip": ip,
                "alert": {"signature": "Test", "severity": severity},
            }
            evidence = {}
            dns, alerts, cves = summarize_events([event] * count, 60, evidence)
            rows = analyze(dns, alerts, cves, {}, {}, 6, 7, evidence)
            scores.append(rows[0]["risk_score"])
        self.assertLess(scores[0], scores[1])
        self.assertLess(scores[1], scores[2])

    def test_risk_boundaries(self):
        """Проверяет уровни риска на границах диапазонов."""
        self.assertEqual(
            [risk_level(x) for x in (0, 30, 60, 80)],
            ["низкий", "средний", "высокий", "критический"],
        )

    def test_log_reader_keeps_good_rows_after_invalid_json_and_encoding(self):
        """Проверяет чтение записей после ошибок JSON и кодировки."""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "eve.json"
            with self.assertLogs("analysis", level="WARNING"):
                self.assertEqual(
                    read_suricata(path)[1]["status"], "unavailable"
                )
            event = {"event_type": "alert"}
            path.write_bytes(b"{invalid\n\xff\n" + json.dumps(event).encode())
            with self.assertLogs("analysis", level="WARNING"):
                events, state = read_suricata(path)
            self.assertEqual(events, [event])
            self.assertEqual(state["status"], "partial")
            self.assertEqual(state["invalid_lines"], 2)


class ApiTests(unittest.TestCase):
    """Проверки обработки ответов и ошибок внешних сервисов."""

    @patch("integrations.requests.request")
    def test_rate_limit_and_timeout(self, request):
        """Проверяет обработку лимита запросов и тайм-аута."""
        request.return_value.status_code = 429
        with self.assertLogs("integrations", level="WARNING"):
            self.assertEqual(
                request_json("GET", "https://example.test", "Test", 1),
                (None, "rate_limited"),
            )
        request.side_effect = requests.Timeout
        with self.assertLogs("integrations", level="WARNING"):
            self.assertEqual(
                request_json("GET", "https://example.test", "Test", 1),
                (None, "timeout"),
            )

    def test_api_parsers(self):
        """Проверяет разбор ответов VirusTotal и Vulners."""
        self.assertIsNone(vt_stats({"data": {}}))
        cve = "CVE-2023-6549"
        bulletin = {
            "cvss": {"score": 5.0},
            "cvss3": {"cvssV3": {"baseScore": 8.2}},
        }
        payload = {
            "result": "OK",
            "data": {"documents": {"CVELIST:" + cve: bulletin}},
        }
        self.assertEqual(vulners_scores(payload, [cve]), {cve: 8.2})

    def test_vulners_provider_metrics(self):
        """Извлекает CVSS 3.1 из метрик при пустой сводке Vulners."""
        cve = "CVE-2021-44228"
        bulletin = {"cvss": {"version": "NONE", "score": 0.0}, "cvss3": {}}
        data = {
            "result": "OK",
            "data": {"documents": {"CVELIST:" + cve: bulletin}},
        }
        self.assertEqual(vulners_scores(data, [cve]), {})
        bulletin["metrics"] = {"adp": {"cvss31": {"baseScore": 10.0}}}
        self.assertEqual(vulners_scores(data, [cve]), {cve: 10.0})
