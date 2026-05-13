"""Integration tests for the rule-based threat detector."""

import pytest
from datetime import datetime
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from logsentinel.db.models import Base, Alert
from logsentinel.core.parsers.base import ParsedLogEntry
from logsentinel.core.detector import ThreatDetector
from logsentinel.core.rule_loader import DetectionRule


RULES_DIR = "rules"


@pytest.fixture
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


@pytest.fixture
def detector():
    return ThreatDetector(rules_dir=RULES_DIR)


def make_auth_entry(ip: str, event_type: str = "failed_password") -> ParsedLogEntry:
    return ParsedLogEntry(
        timestamp=datetime.utcnow(),
        source_ip=ip,
        log_type="auth",
        raw_line=f"May 13 10:00:00 server sshd[1]: {event_type} for root from {ip} port 22 ssh2",
        fields={"event_type": event_type, "user": "root", "ip": ip},
    )


def make_web_entry(ip: str, indicators: list) -> ParsedLogEntry:
    return ParsedLogEntry(
        timestamp=datetime.utcnow(),
        source_ip=ip,
        log_type="web",
        raw_line=f'10/May/2026:10:00:00 +0000 "GET /evil HTTP/1.1" 200 512',
        fields={
            "method": "GET",
            "path": "/evil",
            "status": 200,
            "size": "512",
            "user_agent": "test",
            "attack_indicators": indicators,
        },
    )


class TestBruteForceDetection:
    def test_triggers_after_threshold(self, detector, db_session):
        ip = "1.2.3.4"
        alerts = []
        for _ in range(6):
            alerts += detector.process_entry(make_auth_entry(ip), db_session)
        assert len(alerts) >= 1
        assert any(a.rule_name == "SSH Brute Force" for a in alerts)

    def test_no_alert_below_threshold(self, detector, db_session):
        ip = "5.6.7.8"
        alerts = []
        for _ in range(4):
            alerts += detector.process_entry(make_auth_entry(ip), db_session)
        assert not any(a.rule_name == "SSH Brute Force" for a in alerts)

    def test_alert_severity_is_high(self, detector, db_session):
        ip = "9.10.11.12"
        all_alerts = []
        for _ in range(6):
            all_alerts += detector.process_entry(make_auth_entry(ip), db_session)
        bf_alerts = [a for a in all_alerts if a.rule_name == "SSH Brute Force"]
        assert bf_alerts[0].severity == "HIGH"

    def test_alert_has_source_ip(self, detector, db_session):
        ip = "13.14.15.16"
        all_alerts = []
        for _ in range(6):
            all_alerts += detector.process_entry(make_auth_entry(ip), db_session)
        bf = [a for a in all_alerts if a.rule_name == "SSH Brute Force"]
        assert bf[0].source_ip == ip


class TestWebAttackDetection:
    def test_sqli_triggers_immediately(self, detector, db_session):
        entry = make_web_entry("20.20.20.20", ["sqli_attempt"])
        alerts = detector.process_entry(entry, db_session)
        assert any(a.rule_name == "SQL Injection Attempt" for a in alerts)

    def test_xss_triggers_immediately(self, detector, db_session):
        entry = make_web_entry("21.21.21.21", ["xss_attempt"])
        alerts = detector.process_entry(entry, db_session)
        assert any(a.rule_name == "Cross-Site Scripting (XSS) Attempt" for a in alerts)

    def test_path_traversal_triggers_immediately(self, detector, db_session):
        entry = make_web_entry("22.22.22.22", ["path_traversal"])
        alerts = detector.process_entry(entry, db_session)
        assert any(a.rule_name == "Path Traversal Attempt" for a in alerts)

    def test_mitre_mapping_present(self, detector, db_session):
        entry = make_web_entry("23.23.23.23", ["sqli_attempt"])
        alerts = detector.process_entry(entry, db_session)
        sqli = [a for a in alerts if a.rule_name == "SQL Injection Attempt"]
        assert sqli[0].mitre_technique == "T1190"

    def test_entries_saved_to_db(self, detector, db_session):
        entry = make_web_entry("24.24.24.24", ["sqli_attempt"])
        detector.process_entry(entry, db_session)
        count = db_session.query(Alert).filter(Alert.source_ip == "24.24.24.24").count()
        assert count >= 1
