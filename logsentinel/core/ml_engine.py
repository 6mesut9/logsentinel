"""
Unsupervised anomaly detection using Isolation Forest.

For each unique source IP seen in the last N hours, a feature vector
is computed (request rate, error rate, payload variance, etc.).
IsolationForest then scores each IP; outliers become ML alerts.
"""

import json
from datetime import datetime, timedelta
from typing import Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sqlalchemy.orm import Session

from ..db.models import Alert, LogEntry


class MLAnomalyDetector:
    def __init__(self, contamination: float = 0.05):
        self._clf = IsolationForest(
            contamination=contamination,
            n_estimators=100,
            random_state=42,
        )
        self._scaler = StandardScaler()

    # ------------------------------------------------------------------ #
    # Feature engineering                                                  #
    # ------------------------------------------------------------------ #

    def _load_window(self, db: Session, hours: int = 24) -> pd.DataFrame:
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        rows = []
        for log in db.query(LogEntry).filter(LogEntry.timestamp > cutoff).all():
            row: dict = {
                "source_ip": log.source_ip,
                "timestamp": log.timestamp,
                "log_type": log.log_type,
            }
            try:
                row.update(json.loads(log.parsed_fields or "{}"))
            except (json.JSONDecodeError, TypeError):
                pass
            rows.append(row)
        return pd.DataFrame(rows) if rows else pd.DataFrame()

    def _build_features(self, df: pd.DataFrame) -> pd.DataFrame:
        records = []
        for ip, grp in df.groupby("source_ip"):
            if len(grp) < 3 or ip is None:
                continue

            times = sorted(grp["timestamp"].dropna().tolist())
            diffs = [
                (times[i + 1] - times[i]).total_seconds()
                for i in range(len(times) - 1)
            ]

            failed_auth = (grp.get("event_type", pd.Series()) == "failed_password").sum()
            status_col = pd.to_numeric(grp.get("status", pd.Series()), errors="coerce")
            error_rate = float(status_col.ge(400).sum() / len(grp)) if len(status_col) else 0.0
            size_col = pd.to_numeric(grp.get("size", pd.Series()), errors="coerce")

            records.append(
                {
                    "source_ip": ip,
                    "request_count": len(grp),
                    "unique_paths": grp["path"].nunique() if "path" in grp else 0,
                    "error_rate": error_rate,
                    "avg_req_interval_s": float(np.mean(diffs)) if diffs else 0.0,
                    "std_req_interval_s": float(np.std(diffs)) if len(diffs) > 1 else 0.0,
                    "method_diversity": grp["method"].nunique() if "method" in grp else 0,
                    "avg_payload_bytes": float(size_col.mean()) if size_col.notna().any() else 0.0,
                    "failed_auth_count": int(failed_auth),
                }
            )
        return pd.DataFrame(records) if records else pd.DataFrame()

    # ------------------------------------------------------------------ #
    # Detection                                                            #
    # ------------------------------------------------------------------ #

    def train_and_detect(self, db: Session) -> list[dict]:
        df = self._load_window(db)
        if df.empty:
            return []

        feat_df = self._build_features(df)
        if feat_df.empty or len(feat_df) < 5:
            return []

        feature_cols = [c for c in feat_df.columns if c != "source_ip"]
        X = feat_df[feature_cols].fillna(0).to_numpy()
        X_scaled = self._scaler.fit_transform(X)

        labels = self._clf.fit_predict(X_scaled)
        scores = self._clf.score_samples(X_scaled)

        anomalies = []
        suppress_window = datetime.utcnow() - timedelta(hours=1)

        for idx, (label, score) in enumerate(zip(labels, scores)):
            if label != -1:
                continue

            ip = feat_df.iloc[idx]["source_ip"]
            if not ip:
                continue

            already = (
                db.query(Alert)
                .filter(
                    Alert.source_ip == ip,
                    Alert.is_ml_alert == True,
                    Alert.created_at > suppress_window,
                )
                .first()
            )
            if already:
                continue

            features = {col: float(feat_df.iloc[idx][col]) for col in feature_cols}
            alert = Alert(
                rule_name="ML: Behavioral Anomaly",
                severity="MEDIUM",
                source_ip=ip,
                description=f"Isolation Forest flagged {ip} as a statistical outlier",
                evidence=json.dumps({"anomaly_score": float(score), "features": features}),
                is_ml_alert=True,
                anomaly_score=float(score),
            )
            db.add(alert)
            anomalies.append({"ip": ip, "score": float(score), "features": features})

        if anomalies:
            db.commit()

        return anomalies
