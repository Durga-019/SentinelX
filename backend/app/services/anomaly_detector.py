from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import numpy as np

from app.ml.models import AnomalyDetectorModel
from app.models.security_event import SecurityEvent

_FAILED_TYPES = {"failed_login", "ssh_failed_login", "auth_failure", "rdp_failed_login"}
_LOGIN_TYPES = _FAILED_TYPES | {
    "login_success",
    "ssh_login_success",
    "auth_success",
    "rdp_login_success",
}


def _ensure_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


class AnomalyDetectorService:
    """Behavioral anomaly detection service backed by IsolationForest."""

    ANOMALY_THRESHOLD = 0.62

    def __init__(self) -> None:
        self.model = AnomalyDetectorModel()

    def extract_feature_vector(
        self,
        event: SecurityEvent,
        context_events: List[SecurityEvent],
    ) -> List[float]:
        """Extract 5 behavioral numeric features for an event within a 1-hour context."""
        event_ts = _ensure_utc(event.timestamp)
        window_start = event_ts - timedelta(hours=1)
        window_end = event_ts + timedelta(seconds=1)

        related = [
            ev
            for ev in context_events
            if window_start <= _ensure_utc(ev.timestamp) <= window_end
            and (
                (event.user_name and ev.user_name == event.user_name)
                or (event.source_ip and ev.source_ip == event.source_ip)
            )
        ]
        if not related:
            related = [event]

        login_frequency = float(
            sum(1 for ev in related if (ev.event_type or "").lower() in _LOGIN_TYPES)
        )
        # Ensure at least 1 when analyzing non-login access bursts
        distinct_targets = {
            ev.dest_ip or ev.normalized_data.get("host") or ev.event_type
            for ev in related
        }
        access_pattern_score = float(max(1, len(distinct_targets)))

        bytes_out = (
            event.normalized_data.get("bytes_out")
            or event.raw_data.get("bytes_out")
            or event.normalized_data.get("data_volume_kb")
            or 128
        )
        try:
            data_volume_kb = float(bytes_out)
            if "bytes_out" in event.normalized_data or "bytes_out" in event.raw_data:
                data_volume_kb = data_volume_kb / 1024.0
        except (TypeError, ValueError):
            data_volume_kb = 128.0

        hour_of_day = float(event_ts.hour)

        failed_count = sum(
            1 for ev in related if (ev.event_type or "").lower() in _FAILED_TYPES
        )
        failed_ratio = float(failed_count) / float(max(1, len(related)))

        return [
            login_frequency,
            access_pattern_score,
            max(0.0, data_volume_kb),
            hour_of_day,
            failed_ratio,
        ]

    def train_on_historical_events(
        self, historical_events: List[SecurityEvent], save: bool = True
    ) -> Dict[str, Any]:
        """Train the underlying IsolationForest model from stored security events."""
        if len(historical_events) < 10:
            self.model.ensure_trained()
            if save:
                self.model.save()
            return {"status": "baseline_trained", "sample_count": len(historical_events)}

        vectors = [
            self.extract_feature_vector(ev, historical_events)
            for ev in historical_events
        ]
        feature_matrix = np.array(vectors, dtype=float)
        self.model.train(feature_matrix)
        saved_path = self.model.save() if save else None
        return {
            "status": "trained",
            "sample_count": len(vectors),
            "model_path": saved_path,
        }

    def detect_anomalies(
        self,
        new_events: List[SecurityEvent],
        historical_events: Optional[List[SecurityEvent]] = None,
    ) -> List[Dict[str, Any]]:
        """Score incoming events and return ML anomaly detections above threshold."""
        if not new_events:
            return []

        context = list(historical_events or []) + list(new_events)
        vectors = [self.extract_feature_vector(ev, context) for ev in new_events]
        feature_matrix = np.array(vectors, dtype=float)
        predictions = self.model.predict(feature_matrix)

        anomalies: List[Dict[str, Any]] = []
        for ev, vec, pred in zip(new_events, vectors, predictions):
            if pred["is_anomaly"] and pred["anomaly_score"] >= self.ANOMALY_THRESHOLD:
                anomalies.append(
                    {
                        "event": ev,
                        "anomaly_score": pred["anomaly_score"],
                        "decision_score": pred["decision_score"],
                        "features": {
                            "login_frequency": vec[0],
                            "access_pattern_score": vec[1],
                            "data_volume_kb": round(vec[2], 2),
                            "hour_of_day": vec[3],
                            "failed_ratio": round(vec[4], 3),
                        },
                    }
                )
        return anomalies


anomaly_detector = AnomalyDetectorService()
