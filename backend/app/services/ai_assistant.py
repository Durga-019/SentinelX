from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.models.alert import Alert
from app.models.security_event import SecurityEvent
from app.services.ip_intelligence import ip_intelligence_service


class AIAssistantService:
    """Structured AI-style SOC analyst explanation generator."""

    def generate_alert_explanation(
        self,
        alert: Alert,
        event: Optional[SecurityEvent] = None,
    ) -> str:
        """Build a detailed, analyst-ready structured explanation for an alert."""
        rule_name = alert.rule_name
        rule_lower = rule_name.lower()
        tactic = alert.mitre_tactic or "Unknown Tactic"
        technique = alert.mitre_technique or "Unknown Technique"
        risk_score = alert.risk_score

        source_ip = event.source_ip if event and event.source_ip else "N/A"
        dest_ip = event.dest_ip if event and event.dest_ip else "N/A"
        user_name = event.user_name if event and event.user_name else "unknown"
        event_type = event.event_type if event else "security_event"
        fallback_ts = alert.created_at or datetime.now(timezone.utc)
        ts_str = (
            event.timestamp.isoformat()
            if event and event.timestamp
            else fallback_ts.isoformat()
        )
        host = (
            event.normalized_data.get("host")
            if event and isinstance(event.normalized_data, dict)
            else None
        ) or "monitored-asset"
        message = (
            event.normalized_data.get("message")
            or event.normalized_data.get("command")
            if event and isinstance(event.normalized_data, dict)
            else None
        ) or "No supplemental message captured."

        ip_intel: Optional[Dict[str, Any]] = None
        if event and event.source_ip:
            try:
                ip_intel = ip_intelligence_service.lookup_ip(event.source_ip)
            except ValueError:
                ip_intel = None

        what_happened = self._build_what_happened(
            rule_lower, rule_name, user_name, source_ip, dest_ip, host, ts_str
        )
        why_suspicious = self._build_why_suspicious(
            rule_lower, risk_score, tactic, technique, ip_intel
        )
        evidence_lines = self._build_evidence(
            event_type, ts_str, source_ip, dest_ip, user_name, host, message, ip_intel
        )
        investigation_steps = self._build_investigation_steps(rule_lower, user_name, source_ip, host)
        recommended_actions = self._build_recommended_actions(rule_lower, source_ip, user_name, host)

        sections = [
            f"## SentinelX AI Threat Analysis: {rule_name}",
            f"**Severity:** `{alert.severity.value.upper()}` | **Risk Score:** `{risk_score}/100` | **MITRE ATT&CK:** `{tactic}` -> `{technique}`",
            "",
            "### 1. What Happened",
            what_happened,
            "",
            "### 2. Why This Is Suspicious",
            why_suspicious,
            "",
            "### 3. Key Evidence & Telemetry",
            "\n".join(f"- {item}" for item in evidence_lines),
            "",
            "### 4. Recommended Investigation Steps",
            "\n".join(f"{idx}. {step}" for idx, step in enumerate(investigation_steps, start=1)),
            "",
            "### 5. Recommended Containment & Response Actions",
            "\n".join(f"- {action}" for action in recommended_actions),
        ]
        return "\n".join(sections)

    @staticmethod
    def _build_what_happened(
        rule_lower: str,
        rule_name: str,
        user_name: str,
        source_ip: str,
        dest_ip: str,
        host: str,
        ts_str: str,
    ) -> str:
        if "brute" in rule_lower:
            return (
                f"At `{ts_str}`, SentinelX observed a high-velocity burst of failed authentication "
                f"attempts targeting account `{user_name}` on host `{host}` (`{dest_ip}`) originating "
                f"from source IP `{source_ip}`."
            )
        if "impossible travel" in rule_lower:
            return (
                f"Account `{user_name}` successfully authenticated from `{source_ip}` at `{ts_str}`, "
                f"shortly after an active session from a geographically distant region, indicating "
                f"physically impossible transit between logins."
            )
        if "privilege" in rule_lower:
            return (
                f"At `{ts_str}`, account `{user_name}` attempted or executed a privilege elevation "
                f"operation on `{host}` (`{source_ip}` -> `{dest_ip}`), triggering `{rule_name}`."
            )
        if "suspicious process" in rule_lower or "scripting" in rule_lower:
            return (
                f"A potentially malicious or obfuscated process execution was detected on `{host}` "
                f"under user context `{user_name}` at `{ts_str}`."
            )
        if "port scan" in rule_lower:
            return (
                f"Source IP `{source_ip}` systematically probed multiple network ports against `{dest_ip}` "
                f"around `{ts_str}`, matching network reconnaissance behavior."
            )
        if "anomaly" in rule_lower:
            return (
                f"The SentinelX IsolationForest behavioral model detected an out-of-baseline telemetry "
                f"spike associated with user `{user_name}` and IP `{source_ip}` at `{ts_str}`."
            )
        return (
            f"Detection rule `{rule_name}` triggered at `{ts_str}` involving user `{user_name}`, "
            f"source IP `{source_ip}`, and target `{dest_ip}` (`{host}`)."
        )

    @staticmethod
    def _build_why_suspicious(
        rule_lower: str,
        risk_score: int,
        tactic: str,
        technique: str,
        ip_intel: Optional[Dict[str, Any]],
    ) -> str:
        reasons: List[str] = [
            f"This activity aligns with MITRE ATT&CK **{tactic}** / **{technique}** and received a composite risk score of **{risk_score}/100**."
        ]
        if ip_intel and ip_intel.get("is_malicious"):
            cats = ", ".join(ip_intel.get("threat_categories", []))
            geo = ip_intel.get("geolocation", {})
            reasons.append(
                f"Source IP `{ip_intel['ip']}` carries a threat reputation score of "
                f"**{ip_intel['reputation_score']}/100** ({geo.get('country', 'Unknown')}) "
                f"and is tagged for: `{cats}`."
            )
        if "brute" in rule_lower:
            reasons.append(
                "Repeated rapid login failures often precede account takeover when paired with default or leaked credentials."
            )
        elif "suspicious process" in rule_lower:
            reasons.append(
                "Living-off-the-land binaries, encoded scripts, or reverse-shell patterns are commonly used to bypass signature-only AV."
            )
        elif "privilege" in rule_lower:
            reasons.append(
                "Unauthorized privilege escalation grants attackers persistence, credential access, and lateral movement capability."
            )
        elif "unusual" in rule_lower:
            reasons.append(
                "Access occurring during off-hours (00:00-05:00 UTC) deviates from standard workforce schedules."
            )
        return " ".join(reasons)

    @staticmethod
    def _build_evidence(
        event_type: str,
        ts_str: str,
        source_ip: str,
        dest_ip: str,
        user_name: str,
        host: str,
        message: str,
        ip_intel: Optional[Dict[str, Any]],
    ) -> List[str]:
        items = [
            f"**Event Type:** `{event_type}` observed at `{ts_str}`",
            f"**Network Path:** `{source_ip}` -> `{dest_ip}` (Host: `{host}`)",
            f"**Target / Actor Identity:** `{user_name}`",
            f"**Telemetry Payload:** `{message[:260]}`",
        ]
        if ip_intel and not ip_intel.get("is_private"):
            geo = ip_intel.get("geolocation", {})
            items.append(
                f"**IP Intelligence:** Reputation `{ip_intel['reputation_score']}/100`, "
                f"Location `{geo.get('city')}, {geo.get('country')}` (`{geo.get('asn')}`)"
            )
        return items

    @staticmethod
    def _build_investigation_steps(
        rule_lower: str, user_name: str, source_ip: str, host: str
    ) -> List[str]:
        steps = [
            f"Correlate all authentication and network events for `{source_ip}` and `{user_name}` over the past 24 hours.",
            f"Verify whether `{user_name}` has an authorized change ticket or maintenance window on `{host}`.",
        ]
        if "brute" in rule_lower or "impossible travel" in rule_lower:
            steps.append(
                f"Check if any successful login (`login_success`) followed the failed attempts for `{user_name}`."
            )
        if "suspicious process" in rule_lower or "privilege" in rule_lower:
            steps.append(
                f"Inspect parent-child process tree, loaded modules, and outbound connections on `{host}`."
            )
        steps.append(
            "Escalate to a tracked Security Incident if unauthorized access or lateral movement indicators are confirmed."
        )
        return steps

    @staticmethod
    def _build_recommended_actions(
        rule_lower: str, source_ip: str, user_name: str, host: str
    ) -> List[str]:
        actions: List[str] = []
        if source_ip and source_ip != "N/A":
            actions.append(
                f"**Block Source IP (`block_ip`):** Submit containment action for `{source_ip}` at perimeter firewall."
            )
        if user_name and user_name != "unknown":
            actions.append(
                f"**Disable / Reset Account (`disable_account`):** Temporarily suspend `{user_name}` and revoke active sessions/tokens."
            )
        if "suspicious process" in rule_lower or "privilege" in rule_lower:
            actions.append(
                f"**Isolate Host (`isolate_host`):** Quarantine `{host}` pending forensic triage and process termination (`kill_process`)."
            )
        if not actions:
            actions.append(
                "**Monitor & Document:** Retain forensic artifacts and mark alert as `investigating` during analyst review."
            )
        return actions


ai_assistant = AIAssistantService()
