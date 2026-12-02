from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.models.security_event import SecurityEvent, Severity
from app.services.ip_intelligence import ip_intelligence_service
from app.services.mitre_mapping import get_mitre_mapping

_SEVERITY_WEIGHTS: Dict[Severity, int] = {
    Severity.CRITICAL: 35,
    Severity.HIGH: 25,
    Severity.MEDIUM: 15,
    Severity.LOW: 8,
    Severity.INFO: 3,
}

_PRIVILEGED_USERS = {
    "root",
    "admin",
    "administrator",
    "sysadmin",
    "system",
    "svc_backup",
    "db_admin",
    "secops",
}


class RiskScorer:
    """Calculate normalized 0-100 risk scores for security events and alerts."""

    def calculate_risk_score(
        self,
        event: SecurityEvent,
        rule_key: str,
        event_frequency: int = 1,
        anomaly_score: float = 0.0,
        ip_reputation: Optional[int] = None,
    ) -> int:
        """Compute bounded risk score (0-100) across multiple threat factors."""
        result = self.score_with_breakdown(
            event=event,
            rule_key=rule_key,
            event_frequency=event_frequency,
            anomaly_score=anomaly_score,
            ip_reputation=ip_reputation,
        )
        return result["total_score"]

    def score_with_breakdown(
        self,
        event: SecurityEvent,
        rule_key: str,
        event_frequency: int = 1,
        anomaly_score: float = 0.0,
        ip_reputation: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Compute risk score along with factor-by-factor breakdown for explainability."""
        mitre = get_mitre_mapping(rule_key)
        effective_severity = self._max_severity(event.severity, mitre["severity"])

        # 1. Severity baseline (up to 35)
        severity_component = _SEVERITY_WEIGHTS.get(effective_severity, 10)

        # 2. Event frequency / burst intensity (up to 15)
        freq = max(1, event_frequency)
        frequency_component = min(15, int((freq - 1) * 2.5))

        # 3. Source IP reputation (up to 20)
        if ip_reputation is None and event.source_ip:
            try:
                intel = ip_intelligence_service.lookup_ip(event.source_ip)
                ip_reputation = int(intel["reputation_score"])
            except ValueError:
                ip_reputation = 0
        ip_rep_val = int(ip_reputation or 0)
        ip_component = min(20, int(round(ip_rep_val * 0.20)))

        # 4. Time-of-day deviation (0 or 8)
        raw_ts = event.timestamp or datetime.now(timezone.utc)
        ts = (
            raw_ts.replace(tzinfo=timezone.utc)
            if raw_ts.tzinfo is None
            else raw_ts.astimezone(timezone.utc)
        )
        utc_hour = ts.hour
        is_off_hours = utc_hour < 6 or utc_hour >= 21 or ts.weekday() >= 5
        time_component = 8 if is_off_hours else 0

        # 5. User privilege & behavioral anomaly deviation (up to 12)
        user_lower = (event.user_name or "").strip().lower()
        priv_bonus = 5 if user_lower in _PRIVILEGED_USERS else 0
        anomaly_bonus = min(7, int(round(max(0.0, min(1.0, anomaly_score)) * 7)))
        behavior_component = min(12, priv_bonus + anomaly_bonus)

        # 6. MITRE technique severity weight (up to 15)
        mitre_component = min(15, int(round(mitre.get("technique_weight", 10) * 0.6)))

        raw_total = (
            severity_component
            + frequency_component
            + ip_component
            + time_component
            + behavior_component
            + mitre_component
        )
        total_score = max(0, min(100, raw_total))

        return {
            "total_score": total_score,
            "breakdown": {
                "severity_component": severity_component,
                "frequency_component": frequency_component,
                "ip_reputation_component": ip_component,
                "time_of_day_component": time_component,
                "user_behavior_component": behavior_component,
                "mitre_technique_component": mitre_component,
            },
            "ip_reputation": ip_rep_val,
            "is_off_hours": is_off_hours,
        }

    @staticmethod
    def _max_severity(a: Severity, b: Severity) -> Severity:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return a if order[a] >= order[b] else b


risk_scorer = RiskScorer()
