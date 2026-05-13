from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from ...db.database import get_db
from ...db.models import Alert, LogEntry

router = APIRouter(tags=["stats"])


@router.get("/stats", summary="Aggregated dashboard statistics")
def get_stats(db: Session = Depends(get_db)):
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)

    total_logs = db.query(func.count(LogEntry.id)).scalar() or 0
    active_alerts = (
        db.query(func.count(Alert.id)).filter(Alert.dismissed == False).scalar() or 0
    )
    alerts_24h = (
        db.query(func.count(Alert.id))
        .filter(Alert.created_at > last_24h, Alert.dismissed == False)
        .scalar()
        or 0
    )
    critical = (
        db.query(func.count(Alert.id))
        .filter(Alert.severity == "CRITICAL", Alert.dismissed == False)
        .scalar()
        or 0
    )
    ml_alerts = (
        db.query(func.count(Alert.id))
        .filter(Alert.is_ml_alert == True, Alert.dismissed == False)
        .scalar()
        or 0
    )

    top_attackers = (
        db.query(Alert.source_ip, func.count(Alert.id).label("n"))
        .filter(Alert.dismissed == False, Alert.source_ip != None)
        .group_by(Alert.source_ip)
        .order_by(desc("n"))
        .limit(10)
        .all()
    )

    sev_dist = (
        db.query(Alert.severity, func.count(Alert.id).label("n"))
        .filter(Alert.dismissed == False)
        .group_by(Alert.severity)
        .all()
    )

    rule_dist = (
        db.query(Alert.rule_name, func.count(Alert.id).label("n"))
        .filter(Alert.dismissed == False)
        .group_by(Alert.rule_name)
        .order_by(desc("n"))
        .limit(10)
        .all()
    )

    return {
        "total_logs_ingested": total_logs,
        "active_alerts": active_alerts,
        "alerts_last_24h": alerts_24h,
        "critical_alerts": critical,
        "ml_alerts": ml_alerts,
        "top_attackers": [{"ip": ip, "count": n} for ip, n in top_attackers],
        "severity_distribution": {s: n for s, n in sev_dist},
        "rule_distribution": [{"rule": r, "count": n} for r, n in rule_dist],
    }


@router.get("/timeline", summary="Hourly alert counts for a time window")
def get_timeline(
    hours: int = Query(24, ge=1, le=168),
    db: Session = Depends(get_db),
):
    cutoff = datetime.utcnow() - timedelta(hours=hours)
    alerts = (
        db.query(Alert)
        .filter(Alert.created_at > cutoff)
        .order_by(Alert.created_at)
        .all()
    )

    buckets: dict[str, dict] = {}
    for a in alerts:
        key = a.created_at.strftime("%Y-%m-%dT%H:00:00")
        if key not in buckets:
            buckets[key] = {
                "timestamp": key,
                "total": 0,
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
            }
        buckets[key]["total"] += 1
        sev = a.severity if a.severity in buckets[key] else "LOW"
        buckets[key][sev] += 1

    return {"timeline": sorted(buckets.values(), key=lambda x: x["timestamp"])}
