from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, Text
from sqlalchemy.orm import DeclarativeBase
from datetime import datetime


class Base(DeclarativeBase):
    pass


class LogEntry(Base):
    __tablename__ = "log_entries"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source_ip = Column(String(45), index=True)
    log_type = Column(String(20))
    raw_line = Column(Text)
    parsed_fields = Column(Text)  # JSON blob
    ingested_at = Column(DateTime, default=datetime.utcnow)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    rule_name = Column(String(100))
    severity = Column(String(20))
    source_ip = Column(String(45), index=True)
    description = Column(Text)
    evidence = Column(Text)  # JSON
    mitre_tactic = Column(String(20), nullable=True)
    mitre_technique = Column(String(20), nullable=True)
    dismissed = Column(Boolean, default=False)
    is_ml_alert = Column(Boolean, default=False)
    anomaly_score = Column(Float, nullable=True)
