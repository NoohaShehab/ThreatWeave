"""Unit and live-document Pydantic validation tests for Alert Normalizer."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from normalizer.normalizer import (
    MissingSourceIPError,
    normalize_aggregate_detection,
    normalize_event_detection,
)
from normalizer.schema import AlertSchema


class TestAlertNormalizer(unittest.TestCase):
    def test_custom_network_port_scan(self):
        alert = normalize_aggregate_detection(
            rule_id="N-01",
            alert_type="network_port_scan",
            rule_title="TCP Vertical Port Scan",
            severity="high",
            data_stream="logs-debian-default",
            source_ip="100.109.153.126",
            target_ip="100.73.235.62",
            target_asset="fs-srv-01",
            timestamp="2026-12-11T18:10:00Z",
            evidence=[
                {
                    "data_stream": "logs-debian-default",
                    "doc_id": "SampleConnDoc01",
                    "zeek_uid": "C9xMockUid123",
                    "event_dataset": "zeek.connection",
                }
            ],
            metrics={"distinct_destination_ports": 16, "total_connections": 18, "time_window": "5m", "detection_source": "zeek"},
            tags=["attack.discovery", "attack.t1046"],
        )
        self.assertIsInstance(alert, AlertSchema)
        self.assertEqual(alert.rule_type, "custom")
        self.assertEqual(str(alert.source.ip), "100.109.153.126")
        self.assertEqual(alert.details["distinct_destination_ports"], 16)

    def test_sigma_web_sqli_real_evidence_no_secret_body_dump(self):
        hit = {
            "_index": ".ds-logs-webserver-default-2026.12.10-000001",
            "_id": "AaJmik4pRA2igbWZB7_t",
            "_source": {
                "@timestamp": "2026-12-11T19:17:58.323Z",
                "event": {"dataset": "modsecurity.audit"},
                "log_source": "modsecurity",
                "host": {"name": "web-server"},
                "source": {"ip": "100.109.153.126"},
                "destination": {"ip": "100.90.215.105"},
                "url": {"original": "/dvwa/vulnerabilities/sqli/"},
                "http": {"request": {"method": "POST", "body": {"content": "secret_should_not_be_dumped_whole"}}},
                "modsecurity": {"transaction_id": "axxMZstBWNOThUxM9QuuXgAAAAM", "rule_id": ["942100"]},
            },
        }
        alert = normalize_event_detection(
            rule_id="5513deaf-f49a-46c2-a6c8-3f111b5cb453",
            rule_type="sigma",
            alert_type="sql_injection",
            rule_title="SQL Injection Strings In URI",
            severity="high",
            data_stream="logs-webserver-default",
            hits=[hit],
            tags=["attack.initial-access", "attack.t1190"],
            matched_fields={"url.original": "/dvwa/vulnerabilities/sqli/", "modsecurity.rule_id": ["942100"]},
        )
        self.assertEqual(alert.rule_type, "sigma")
        self.assertEqual(alert.evidence[0]["modsecurity_tx_id"], "axxMZstBWNOThUxM9QuuXgAAAAM")
        self.assertNotIn("secret_should_not_be_dumped_whole", json.dumps(alert.model_dump(mode="json")))

    def test_ssh_message_ip_extraction(self):
        hit = {
            "_index": ".ds-logs-debian-default-2026.12.07-000001",
            "_id": "SshFailSample01",
            "_source": {
                "@timestamp": "2026-12-11T18:05:44.478Z",
                "host": {"name": "fs-srv-01"},
                "log": {"syslog": {"appname": "sshd-session"}},
                "message": "Failed password for invalid user testuser from 192.168.100.128 port 55638 ssh2",
            },
        }
        alert = normalize_event_detection(
            rule_id="H-01",
            rule_type="custom",
            alert_type="ssh_brute_force",
            rule_title="SSH Brute Force",
            severity="high",
            data_stream="logs-debian-default",
            hits=[hit],
            tags=["attack.credential-access", "attack.t1110.001"],
        )
        self.assertEqual(str(alert.source.ip), "192.168.100.128")
        self.assertEqual(str(alert.target.ip), "100.73.235.62")

    def test_missing_source_ip_never_fabricated(self):
        hit = {
            "_index": ".ds-logs-debian-default-2026.12.07-000001",
            "_id": "LocalAudit01",
            "_source": {"@timestamp": "2026-12-11T20:00:00Z", "host": {"name": "fs-srv-01"}},
        }
        with self.assertRaises(MissingSourceIPError):
            normalize_event_detection(
                rule_id="977ef627-4539-4875-adf4-ed8f780c4922",
                rule_type="sigma",
                alert_type="audit_config_change",
                rule_title="Auditing Configuration Changes on Linux Host",
                severity="high",
                data_stream="logs-debian-default",
                hits=[hit],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
