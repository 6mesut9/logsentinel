"""Unit tests for log parsers."""

import pytest
from logsentinel.core.parsers.auth_log import AuthLogParser
from logsentinel.core.parsers.web_log import WebLogParser
from logsentinel.core.parsers import parse_line


class TestAuthLogParser:
    parser = AuthLogParser()

    def test_failed_password(self):
        line = "May 13 08:01:12 server sshd[1234]: Failed password for root from 192.168.1.1 port 22 ssh2"
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.source_ip == "192.168.1.1"
        assert entry.fields["event_type"] == "failed_password"
        assert entry.fields["user"] == "root"

    def test_failed_password_invalid_user(self):
        line = "May 13 10:00:00 server sshd[9999]: Failed password for invalid user ftp from 10.0.0.1 port 55555 ssh2"
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.fields["event_type"] == "failed_password"

    def test_accepted_auth(self):
        line = "May 13 08:02:00 server sshd[2200]: Accepted password for alice from 10.0.0.5 port 44123 ssh2"
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.fields["event_type"] == "accepted_auth"
        assert entry.source_ip == "10.0.0.5"

    def test_invalid_user(self):
        line = "May 13 08:05:33 server sshd[2200]: Invalid user tomcat from 203.0.113.45"
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.fields["event_type"] == "invalid_user"
        assert entry.source_ip == "203.0.113.45"

    def test_max_auth_exceeded(self):
        line = "May 13 08:10:05 server sshd[2300]: error: maximum authentication attempts exceeded for root from 1.2.3.4 port 12345 ssh2"
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.fields["event_type"] == "max_auth_exceeded"

    def test_can_parse_rejects_web_log(self):
        line = '1.2.3.4 - - [13/May/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla"'
        assert not self.parser.can_parse(line)


class TestWebLogParser:
    parser = WebLogParser()

    def test_normal_request(self):
        line = '192.168.1.1 - - [13/May/2026:09:00:01 +0000] "GET /index.html HTTP/1.1" 200 4523 "-" "Mozilla/5.0"'
        entry = self.parser.parse(line)
        assert entry is not None
        assert entry.source_ip == "192.168.1.1"
        assert entry.fields["status"] == 200
        assert entry.fields["attack_indicators"] == []

    def test_sqli_detection(self):
        line = """192.168.1.99 - - [13/May/2026:09:02:10 +0000] "GET /login?id=1' OR '1'='1 HTTP/1.1" 200 512 "-" "python-requests/2.28" """
        entry = self.parser.parse(line)
        assert entry is not None
        assert "sqli_attempt" in entry.fields["attack_indicators"]

    def test_xss_detection(self):
        line = """10.0.0.5 - - [13/May/2026:09:02:12 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 256 "-" "Mozilla" """
        entry = self.parser.parse(line)
        assert entry is not None
        assert "xss_attempt" in entry.fields["attack_indicators"]

    def test_path_traversal(self):
        line = '10.0.0.5 - - [13/May/2026:09:03:00 +0000] "GET /../../etc/passwd HTTP/1.1" 400 256 "-" "Nikto/2.1.6"'
        entry = self.parser.parse(line)
        assert entry is not None
        assert "path_traversal" in entry.fields["attack_indicators"]

    def test_scanner_ua(self):
        line = '10.0.0.5 - - [13/May/2026:09:03:01 +0000] "GET /admin HTTP/1.1" 404 256 "-" "sqlmap/1.7"'
        entry = self.parser.parse(line)
        assert entry is not None
        assert "scanner_ua" in entry.fields["attack_indicators"]

    def test_scan_probe_404(self):
        line = '10.0.0.5 - - [13/May/2026:09:03:02 +0000] "GET /wp-login.php HTTP/1.1" 404 256 "-" "gobuster/3.1"'
        entry = self.parser.parse(line)
        assert entry is not None
        assert "scan_probe" in entry.fields["attack_indicators"]

    def test_can_parse_rejects_auth_log(self):
        line = "May 13 08:01:12 server sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2"
        assert not self.parser.can_parse(line)


class TestAutoDispatch:
    def test_dispatches_auth_line(self):
        line = "May 13 08:01:12 server sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2"
        entry = parse_line(line)
        assert entry is not None
        assert entry.log_type == "auth"

    def test_dispatches_web_line(self):
        line = '1.2.3.4 - - [13/May/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla"'
        entry = parse_line(line)
        assert entry is not None
        assert entry.log_type == "web"

    def test_returns_none_for_unknown(self):
        assert parse_line("this is not a log line at all") is None
        assert parse_line("") is None
