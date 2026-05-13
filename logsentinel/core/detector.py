import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from ..db.models import Alert, LogEntry
from .parsers.base import ParsedLogEntry
from .rule_loader import DetectionRule, load_rules


class ThreatDetector:
    def __init__(self, rules_dir: str):
        self.rules: list[DetectionRule] = load_rules(rules_dir)
        # sliding-window state: rule_name -> ip -> list[datetime]
        self._windows: dict[str, dict[str, list[datetime]]] = defaultdict(
            lambda: defaultdict(list)
        )

    def _prune(self, timestamps: list[datetime], window_sec: int) -> list[datetime]:
        cutoff = datetime.utcnow() - timedelta(seconds=window_sec)
        return [t for t in timestamps if t > cutoff]

    def process_entry(self, entry: ParsedLogEntry, db: Session) -> list[Alert]:
        log_rec = LogEntry(
            timestamp=entry.timestamp,
            source_ip=entry.source_ip,
            log_type=entry.log_type,
            raw_line=entry.raw_line,
            parsed_fields=json.dumps(entry.fields),
        )
        db.add(log_rec)
        db.flush()

        new_alerts: list[Alert] = []

        for rule in self.rules:
            if rule.log_type != entry.log_type:
                continue

            event_type = entry.fields.get("event_type", "")
            attack_indicators: list[str] = entry.fields.get("attack_indicators", [])

            matched = event_type in rule.event_types or any(
                ind in rule.event_types for ind in attack_indicators
            )
            if not matched or not entry.source_ip:
                continue

            ip = entry.source_ip
            bucket = self._windows[rule.name][ip]
            bucket.append(entry.timestamp)
            self._windows[rule.name][ip] = self._prune(bucket, rule.window_seconds)

            count = len(self._windows[rule.name][ip])
            if count < rule.threshold:
                continue

            # Suppress duplicate alert within the same window
            recent_cutoff = datetime.utcnow() - timedelta(seconds=rule.window_seconds)
            already_exists = (
                db.query(Alert)
                .filter(
                    Alert.rule_name == rule.name,
                    Alert.source_ip == ip,
                    Alert.created_at > recent_cutoff,
                    Alert.dismissed == False,
                )
                .first()
            )
            if already_exists:
                continue

            alert = Alert(
                rule_name=rule.name,
                severity=rule.severity,
                source_ip=ip,
                description=(
                    f"{rule.description} — {count} events in {rule.window_seconds}s"
                ),
                evidence=json.dumps(
                    {"trigger_count": count, "last_line": entry.raw_line}
                ),
                mitre_tactic=rule.mitre_tactic,
                mitre_technique=rule.mitre_technique,
            )
            db.add(alert)
            new_alerts.append(alert)
            # Reset window so it doesn't keep re-firing every new event
            self._windows[rule.name][ip] = []

        db.commit()
        return new_alerts
