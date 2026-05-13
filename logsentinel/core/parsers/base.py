from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class ParsedLogEntry:
    timestamp: datetime
    source_ip: Optional[str]
    log_type: str
    raw_line: str
    fields: dict = field(default_factory=dict)


class BaseParser:
    log_type: str = "generic"

    def can_parse(self, line: str) -> bool:
        raise NotImplementedError

    def parse(self, line: str) -> Optional[ParsedLogEntry]:
        raise NotImplementedError
