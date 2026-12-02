from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

from app.models.security_event import SecurityEvent, Severity
from app.services.ip_intelligence import ip_intelligence_service
from app.services.mitre_mapping import get_mitre_mapping


def _ensure_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)

_FAILED_LOGIN_TYPES = {
    "failed_login",
    "ssh_failed_login",
    "auth_failure",
    "rdp_failed_login",
    "login_failed",
}
_SUCCESS_LOGIN_TYPES = {
    "login_success",
    "ssh_login_success",
    "auth_success",
    "rdp_login_success",
}
_PRIV_ESC_TYPES = {
    "privilege_escalation",
    "sudo_abuse",
    "admin_grant",
    "role_change",
}
_SENSITIVE_ACCESS_TYPES = {
    "login_success",
    "ssh_login_success",
    "file_access",
    "sensitive_file_access",
    "database_export",
}
_SUSPICIOUS_CMD_TOKENS = (
    "powershell -enc",
    "powershell.exe -enc",
    "-encodedcommand",
    "invoke-expression",
    "iex(",
    "mimikatz",
    "sekurlsa",
    "nc -e",
    "ncat -e",
    "bash -i",
    "/dev/tcp/",
    "curl ",
    "| sh",
    "| bash",
    "certutil -urlcache",
    "procdump",
    "xmrig",
    "whoami /priv",
    "vssadmin delete shadows",
)
_PRIV_ESC_TOKENS = (
    "sudo ",
    "su root",
    "usermod -ag",
    "sedebugprivilege",
    "net localgroup administrators",
    "chmod +s",
    "visudo",
)


@dataclass
class DetectionMatch:
    """Structured threat detection output for an individual rule hit."""

    event: SecurityEvent
    rule_key: str
    rule_name: str
    severity: Severity
    mitre_tactic: str
    mitre_technique: str
    event_frequency: int
    evidence: Dict[str, Any]


class ThreatDetector:
    """Rule-based threat detection engine mapped to MITRE ATT&CK."""

    BRUTE_FORCE_THRESHOLD = 5
    BRUTE_FORCE_WINDOW = timedelta(minutes=5)
    IMPOSSIBLE_TRAVEL_WINDOW = timedelta(minutes=60)
    PORT_SCAN_THRESHOLD = 10
    PORT_SCAN_WINDOW = timedelta(minutes=5)

    def evaluate_events(
        self,
        new_events: List[SecurityEvent],
        historical_events: Optional[List[SecurityEvent]] = None,
    ) -> List[DetectionMatch]:
        """Evaluate newly ingested events against historical context."""
        context_events = list(historical_events or []) + list(new_events)
        detections: List[DetectionMatch] = []
        seen_keys: Set[Tuple[uuid.UUID, str]] = set()

        def _add_match(
            ev: SecurityEvent,
            rule_key: str,
            freq: int = 1,
            evidence: Optional[Dict[str, Any]] = None,
            severity_override: Optional[Severity] = None,
        ) -> None:
            dedup = (ev.id, rule_key)
            if dedup in seen_keys:
                return
            seen_keys.add(dedup)
            mitre = get_mitre_mapping(rule_key)
            detections.append(
                DetectionMatch(
                    event=ev,
                    rule_key=rule_key,
                    rule_name=mitre["rule_name"],
                    severity=severity_override or mitre["severity"],
                    mitre_tactic=mitre["tactic"],
                    mitre_technique=mitre["technique"],
                    event_frequency=freq,
                    evidence=evidence or {},
                )
            )

        for ev in new_events:
            ev_type = (ev.event_type or "").lower()
            text_blob = self._extract_text(ev)

            # 1. Brute force detection (5+ failed logins in 5 min)
            if ev_type in _FAILED_LOGIN_TYPES:
                burst = self._count_failed_logins(ev, context_events)
                if burst >= self.BRUTE_FORCE_THRESHOLD:
                    _add_match(
                        ev,
                        "brute_force",
                        freq=burst,
                        evidence={
                            "failed_attempts_5m": burst,
                            "source_ip": ev.source_ip,
                            "target_user": ev.user_name,
                        },
                    )

            # 2. Impossible travel detection
            if ev_type in _SUCCESS_LOGIN_TYPES and ev.user_name and ev.source_ip:
                travel_info = self._check_impossible_travel(ev, context_events)
                if travel_info is not None:
                    _add_match(
                        ev,
                        "impossible_travel",
                        freq=2,
                        evidence=travel_info,
                    )

            # 3. Privilege escalation detection
            if (
                ev_type in _PRIV_ESC_TYPES
                or any(tok in text_blob for tok in _PRIV_ESC_TOKENS)
                or ev.normalized_data.get("windows_event_id") in {4672, 4728, 4732}
            ):
                _add_match(
                    ev,
                    "privilege_escalation",
                    freq=1,
                    evidence={"user_name": ev.user_name, "command_or_msg": text_blob[:240]},
                )

            # 4. Suspicious process execution detection
            if (
                ev_type == "suspicious_process"
                or (
                    ev_type in {"process_execution", "command_execution", "system_event"}
                    and any(tok in text_blob for tok in _SUSPICIOUS_CMD_TOKENS)
                )
                or any(tok in text_blob for tok in _SUSPICIOUS_CMD_TOKENS)
            ):
                _add_match(
                    ev,
                    "suspicious_process",
                    freq=1,
                    evidence={"command": text_blob[:300], "user_name": ev.user_name},
                )

            # 5. Unusual hour access detection (00:00 - 05:00 UTC)
            if ev_type in _SENSITIVE_ACCESS_TYPES:
                ev_ts = _ensure_utc(ev.timestamp)
                if 0 <= ev_ts.hour < 5:
                    _add_match(
                        ev,
                        "unusual_hour_access",
                        freq=1,
                        evidence={
                            "utc_hour": ev_ts.hour,
                            "timestamp": ev_ts.isoformat(),
                            "user_name": ev.user_name,
                            "source_ip": ev.source_ip,
                        },
                    )

            # 6. Port scan detection
            port_count, scanned_ports = self._check_port_scan(ev, context_events)
            if ev_type in {"port_scan", "network_scan"} or port_count >= self.PORT_SCAN_THRESHOLD:
                _add_match(
                    ev,
                    "port_scan",
                    freq=max(port_count, 10),
                    evidence={
                        "distinct_ports_5m": port_count,
                        "sample_ports": sorted(list(scanned_ports))[:15],
                        "source_ip": ev.source_ip,
                    },
                )

            # 7. Threat Intelligence IP match
            if ev.source_ip:
                try:
                    intel = ip_intelligence_service.lookup_ip(ev.source_ip)
                    if intel["is_malicious"]:
                        _add_match(
                            ev,
                            "threat_intel_match",
                            freq=1,
                            evidence={
                                "source_ip": ev.source_ip,
                                "reputation_score": intel["reputation_score"],
                                "threat_categories": intel["threat_categories"],
                            },
                        )
                except ValueError:
                    pass

        return detections

    def _count_failed_logins(
        self, target: SecurityEvent, events: List[SecurityEvent]
    ) -> int:
        target_ts = _ensure_utc(target.timestamp)
        window_start = target_ts - self.BRUTE_FORCE_WINDOW
        window_end = target_ts + timedelta(seconds=1)
        count = 0
        for ev in events:
            if (ev.event_type or "").lower() not in _FAILED_LOGIN_TYPES:
                continue
            ev_ts = _ensure_utc(ev.timestamp)
            if not (window_start <= ev_ts <= window_end):
                continue
            same_ip = bool(target.source_ip and ev.source_ip == target.source_ip)
            same_user = bool(target.user_name and ev.user_name == target.user_name)
            if same_ip or same_user:
                count += 1
        return count

    def _check_impossible_travel(
        self, target: SecurityEvent, events: List[SecurityEvent]
    ) -> Optional[Dict[str, Any]]:
        try:
            current_intel = ip_intelligence_service.lookup_ip(target.source_ip or "")
        except ValueError:
            return None
        if current_intel["is_private"]:
            return None

        target_ts = _ensure_utc(target.timestamp)
        current_country = current_intel["geolocation"]["country"]
        window_start = target_ts - self.IMPOSSIBLE_TRAVEL_WINDOW

        for ev in events:
            if ev.id == target.id:
                continue
            if (ev.event_type or "").lower() not in _SUCCESS_LOGIN_TYPES:
                continue
            if ev.user_name != target.user_name or not ev.source_ip:
                continue
            if ev.source_ip == target.source_ip:
                continue
            ev_ts = _ensure_utc(ev.timestamp)
            if not (window_start <= ev_ts <= target_ts):
                continue
            try:
                prev_intel = ip_intelligence_service.lookup_ip(ev.source_ip)
            except ValueError:
                continue
            if prev_intel["is_private"]:
                continue
            prev_country = prev_intel["geolocation"]["country"]
            if prev_country != current_country:
                delta_min = round(
                    abs((target_ts - ev_ts).total_seconds()) / 60.0, 1
                )
                return {
                    "user_name": target.user_name,
                    "previous_ip": ev.source_ip,
                    "previous_country": prev_country,
                    "current_ip": target.source_ip,
                    "current_country": current_country,
                    "minutes_between_logins": delta_min,
                }
        return None

    def _check_port_scan(
        self, target: SecurityEvent, events: List[SecurityEvent]
    ) -> Tuple[int, Set[int]]:
        if not target.source_ip:
            return (0, set())
        target_ts = _ensure_utc(target.timestamp)
        window_start = target_ts - self.PORT_SCAN_WINDOW
        window_end = target_ts + timedelta(seconds=1)
        ports: Set[int] = set()

        for ev in events:
            if ev.source_ip != target.source_ip:
                continue
            ev_ts = _ensure_utc(ev.timestamp)
            if not (window_start <= ev_ts <= window_end):
                continue
            port = ev.normalized_data.get("dest_port") or ev.normalized_data.get("port")
            if port is not None:
                try:
                    ports.add(int(port))
                except (TypeError, ValueError):
                    pass
            extra_ports = ev.normalized_data.get("scanned_ports")
            if isinstance(extra_ports, list):
                for p in extra_ports:
                    try:
                        ports.add(int(p))
                    except (TypeError, ValueError):
                        pass

        return (len(ports), ports)

    @staticmethod
    def _extract_text(ev: SecurityEvent) -> str:
        parts = [
            str(ev.normalized_data.get("command") or ""),
            str(ev.normalized_data.get("command_line") or ""),
            str(ev.normalized_data.get("message") or ""),
            str(ev.raw_data.get("command") or ""),
            str(ev.raw_data.get("message") or ""),
            str(ev.raw_data.get("raw_line") or ""),
        ]
        return " ".join(parts).lower()


threat_detector = ThreatDetector()
