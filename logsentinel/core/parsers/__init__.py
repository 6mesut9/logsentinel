from typing import Optional

from .auth_log import AuthLogParser
from .base import ParsedLogEntry
from .web_log import WebLogParser

_PARSERS = [AuthLogParser(), WebLogParser()]


def parse_line(line: str) -> Optional[ParsedLogEntry]:
    for parser in _PARSERS:
        if parser.can_parse(line):
            return parser.parse(line)
    return None
