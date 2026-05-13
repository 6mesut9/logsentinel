import re
from datetime import datetime
from typing import Optional

from .base import BaseParser, ParsedLogEntry

COMBINED_LOG = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\w+) (?P<path>\S+) HTTP/[^"]+" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

SQLI_RE = re.compile(
    r"(?i)(union[\s%+]+select|'\s*or\s*'|\bor\s+1\s*=\s*1|"
    r"drop\s+table|insert\s+into|select.+from|"
    r"--\s*$|/\*.*?\*/|xp_cmdshell|exec\s*\(|char\s*\(|0x[0-9a-f]{4,})"
)

XSS_RE = re.compile(
    r"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|"
    r"alert\s*\(|<iframe[\s>]|document\.cookie|eval\s*\(|<svg.*?onload)"
)

TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|%252e%252e|"
    r"/etc/passwd|/etc/shadow|/proc/self|"
    r"c%3a[/\\]|cmd\.exe|/bin/sh)",
    re.IGNORECASE,
)

SCANNER_UA_RE = re.compile(
    r"(?i)(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|"
    r"wfuzz|nuclei|burpsuite|zgrab|shodan|censys)"
)


class WebLogParser(BaseParser):
    log_type = "web"

    def can_parse(self, line: str) -> bool:
        return bool(COMBINED_LOG.match(line))

    def _classify(self, path: str, status: int, ua: str) -> list[str]:
        indicators = []
        if SQLI_RE.search(path):
            indicators.append("sqli_attempt")
        if XSS_RE.search(path):
            indicators.append("xss_attempt")
        if TRAVERSAL_RE.search(path):
            indicators.append("path_traversal")
        if SCANNER_UA_RE.search(ua):
            indicators.append("scanner_ua")
        if status == 404:
            indicators.append("scan_probe")
        return indicators

    def parse(self, line: str) -> Optional[ParsedLogEntry]:
        m = COMBINED_LOG.match(line)
        if not m:
            return None

        g = m.groupdict()
        try:
            ts = datetime.strptime(g["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
        except ValueError:
            ts = datetime.utcnow()

        status = int(g["status"])
        ua = g.get("ua") or ""
        indicators = self._classify(g["path"], status, ua)

        return ParsedLogEntry(
            timestamp=ts,
            source_ip=g["ip"],
            log_type=self.log_type,
            raw_line=line.strip(),
            fields={
                "method": g["method"],
                "path": g["path"],
                "status": status,
                "size": g["size"],
                "user_agent": ua,
                "attack_indicators": indicators,
            },
        )
