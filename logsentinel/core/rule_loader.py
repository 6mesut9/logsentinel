from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


@dataclass
class DetectionRule:
    name: str
    description: str
    log_type: str
    event_types: list[str]
    threshold: int
    window_seconds: int
    severity: str
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None


def load_rules(rules_dir: str) -> list[DetectionRule]:
    rules: list[DetectionRule] = []
    path = Path(rules_dir)
    if not path.exists():
        return rules

    for rule_file in sorted(path.glob("*.yaml")):
        with open(rule_file, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        for r in data.get("rules", []):
            rules.append(
                DetectionRule(
                    name=r["name"],
                    description=r["description"],
                    log_type=r["log_type"],
                    event_types=r["event_types"],
                    threshold=r["threshold"],
                    window_seconds=r["window_seconds"],
                    severity=r["severity"],
                    mitre_tactic=r.get("mitre_tactic"),
                    mitre_technique=r.get("mitre_technique"),
                )
            )
    return rules
