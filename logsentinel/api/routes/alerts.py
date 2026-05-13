from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ...db.database import get_db
from ...db.models import Alert

router = APIRouter(tags=["alerts"])

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@router.get("/alerts", summary="List active alerts")
def list_alerts(
    severity: str = Query(None, description="Filter: LOW | MEDIUM | HIGH | CRITICAL"),
    is_ml: bool = Query(None, description="Filter ML-only alerts"),
    dismissed: bool = Query(False),
    limit: int = Query(50, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(Alert).filter(Alert.dismissed == dismissed)
    if severity:
        if severity.upper() not in VALID_SEVERITIES:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")
        q = q.filter(Alert.severity == severity.upper())
    if is_ml is not None:
        q = q.filter(Alert.is_ml_alert == is_ml)

    total = q.count()
    items = q.order_by(desc(Alert.created_at)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "alerts": [
            {
                "id": a.id,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "source_ip": a.source_ip,
                "description": a.description,
                "mitre_tactic": a.mitre_tactic,
                "mitre_technique": a.mitre_technique,
                "is_ml_alert": a.is_ml_alert,
                "anomaly_score": a.anomaly_score,
            }
            for a in items
        ],
    }


@router.delete("/alerts/{alert_id}", summary="Dismiss an alert")
def dismiss_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.dismissed = True
    db.commit()
    return {"status": "dismissed", "id": alert_id}


@router.post("/alerts/{alert_id}/escalate", summary="Escalate alert severity by one level")
def escalate_alert(alert_id: int, db: Session = Depends(get_db)):
    ladder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    current = ladder.index(alert.severity) if alert.severity in ladder else 1
    alert.severity = ladder[min(current + 1, 3)]
    db.commit()
    return {"status": "escalated", "new_severity": alert.severity}
