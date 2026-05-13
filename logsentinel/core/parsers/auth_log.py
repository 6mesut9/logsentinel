import re
from datetime import datetime
from typing import Optional

from .base import BaseParser, ParsedLogEntry

SYSLOG_HEADER = re.compile(r"(\w{3})\s+(\d+)\s+(\d{2}:\d{2}:\d{2})")

PATTERNS = {
    "failed_password": re.compile(
        r"sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"
    ),
    "accepted_auth": re.compile(
        r"sshd\[\d+\]: Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)"
    ),
    "invalid_user": re.compile(
        r"sshd\[\d+\]: Invalid user (\S+) from (\S+)"
    ),
    "connection_closed": re.compile(
        r"sshd\[\d+\]: (?:Disconnect|Connection closed).*?from (\S+)"
    ),
    "max_auth_exceeded": re.compile(
        r"sshd\[\d+\]: error: maximum authentication attempts exceeded.*from (\S+)"
    ),
}

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


class AuthLogParser(BaseParser):
    log_type = "auth"

    def can_parse(self, line: str) -> bool:
        return bool(SYSLOG_HEADER.match(line)) and "sshd" in line

    def parse(self, line: str) -> Optional[ParsedLogEntry]:
        header = SYSLOG_HEADER.match(line)
        ts = datetime.utcnow()
        if header:
            try:
                month = MONTH_MAP.get(header.group(1), 1)
                day = int(header.group(2))
                h, m, s = header.group(3).split(":")
                ts = datetime(datetime.utcnow().year, month, day, int(h), int(m), int(s))
            except (ValueError, KeyError):
                pass

        for event_type, pattern in PATTERNS.items():
            match = pattern.search(line)
            if not match:
                continue

            groups = match.groups()
            ip = None
            user = None

            if event_type == "failed_password":
                user, ip = groups[0], groups[1]
            elif event_type == "accepted_auth":
                user, ip = groups[0], groups[1]
            elif event_type == "invalid_user":
                user, ip = groups[0], groups[1]
            elif event_type in ("connection_closed", "max_auth_exceeded"):
                ip = groups[0]

            return ParsedLogEntry(
                timestamp=ts,
                source_ip=ip,
                log_type=self.log_type,
                raw_line=line.strip(),
                fields={"event_type": event_type, "user": user, "ip": ip},
            )

        return None
