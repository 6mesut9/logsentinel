from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from ...config import config
from ...core.detector import ThreatDetector
from ...core.ml_engine import MLAnomalyDetector
from ...core.parsers import parse_line
from ...db.database import get_db

router = APIRouter(tags=["ingest"])

_detector = ThreatDetector(rules_dir=config.RULES_DIR)
_ml = MLAnomalyDetector(contamination=config.ML_CONTAMINATION)

MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB


@router.post("/ingest", summary="Upload a log file for analysis")
async def ingest_log(
    file: UploadFile = File(..., description="auth.log or Apache/Nginx access log"),
    db: Session = Depends(get_db),
):
    raw = await file.read()
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File too large (max 50 MB)")

    lines = raw.decode("utf-8", errors="replace").splitlines()
    parsed = skipped = rule_alerts = 0

    for line in lines:
        line = line.strip()
        if not line:
            continue
        entry = parse_line(line)
        if entry is None:
            skipped += 1
            continue
        parsed += 1
        rule_alerts += len(_detector.process_entry(entry, db))

    ml_anomalies = _ml.train_and_detect(db)

    return {
        "status": "ok",
        "lines_total": len(lines),
        "lines_parsed": parsed,
        "lines_skipped": skipped,
        "rule_alerts": rule_alerts,
        "ml_anomalies": len(ml_anomalies),
    }
