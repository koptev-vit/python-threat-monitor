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
        self.assertEqual(accepted[0]["risk_score"], 78.2)
        self.assertTrue(all(row["type"] == "ip" for row in rejected))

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
