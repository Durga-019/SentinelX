import asyncio
from datetime import datetime, timedelta, timezone
import logging
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal, init_db
from app.models.alert import Alert, AlertStatus
from app.models.incident import Incident, IncidentStatus
from app.models.incident_event import IncidentEvent
from app.models.log_source import LogSource, LogSourceStatus
from app.models.response_action import ResponseAction, ResponseActionStatus
from app.models.security_event import SecurityEvent, Severity
from app.models.threat_indicator import IndicatorType, ThreatIndicator
from app.models.user import User, UserRole
from app.services.ai_assistant import ai_assistant
from app.services.anomaly_detector import anomaly_detector
from app.services.auth import get_password_hash
from app.services.mitre_mapping import get_mitre_mapping
from app.services.risk_scorer import risk_scorer
from app.services.threat_detector import threat_detector

logger = logging.getLogger("sentinelx.seed")


async def seed_database(session: Optional[AsyncSession] = None) -> Dict[str, Any]:
    """Populate database with realistic demo SOC users, sources, events, alerts, and incidents."""
    owns_session = session is None
    db = session or AsyncSessionLocal()

    try:
        # 1. Seed Users (idempotent by email)
        demo_users = [
            {
                "email": "admin@sentinelx.io",
                "name": "Alex Morgan (SOC Admin)",
                "password": "AdminPassword123!",
                "role": UserRole.ADMIN,
            },
            {
                "email": "analyst@sentinelx.io",
                "name": "Maya Patel (Senior Analyst)",
                "password": "AnalystPassword123!",
                "role": UserRole.ANALYST,
            },
            {
                "email": "viewer@sentinelx.io",
                "name": "Jordan Lee (Executive Viewer)",
                "password": "ViewerPassword123!",
                "role": UserRole.VIEWER,
            },
        ]
        users_by_email: Dict[str, User] = {}
        for u_data in demo_users:
            res = await db.execute(select(User).where(User.email == u_data["email"]))
            existing_user = res.scalar_one_or_none()
            if existing_user is None:
                existing_user = User(
                    email=u_data["email"],
                    name=u_data["name"],
                    hashed_password=get_password_hash(u_data["password"]),
                    role=u_data["role"],
                )
                db.add(existing_user)
                await db.flush()
            users_by_email[u_data["email"]] = existing_user

        # 2. Seed Log Sources
        demo_sources = [
            {
                "name": "prod-ssh-gateway",
                "source_type": "syslog",
                "config": {"facility": "authpriv", "port": 514, "tls": True},
            },
            {
                "name": "win-dc-01-security",
                "source_type": "windows_event",
                "config": {"channel": "Security", "collector": "winlogbeat"},
            },
            {
                "name": "edr-endpoint-telemetry",
                "source_type": "json",
                "config": {"agent_version": "4.2.1", "stream": "realtime"},
            },
            {
                "name": "perimeter-firewall-csv",
                "source_type": "csv",
                "config": {"device": "palo-alto-fw01", "interval_sec": 60},
            },
        ]
        sources_by_name: Dict[str, LogSource] = {}
        for s_data in demo_sources:
            res = await db.execute(
                select(LogSource).where(LogSource.name == s_data["name"])
            )
            existing_source = res.scalar_one_or_none()
            if existing_source is None:
                existing_source = LogSource(
                    name=s_data["name"],
                    source_type=s_data["source_type"],
                    config=s_data["config"],
                    status=LogSourceStatus.ACTIVE,
                )
                db.add(existing_source)
                await db.flush()
            sources_by_name[s_data["name"]] = existing_source

        # 3. Seed Threat Indicators
        now = datetime.now(timezone.utc)
        demo_indicators = [
            (
                IndicatorType.IP,
                "185.220.101.45",
                94,
                "AbuseIPDB / Tor Exit List",
                ["tor_exit_node", "ssh_bruteforce"],
            ),
            (
                IndicatorType.IP,
                "45.155.205.233",
                91,
                "AlienVault OTX",
                ["botnet", "ssh_bruteforce"],
            ),
            (
                IndicatorType.IP,
                "91.240.118.168",
                89,
                "Spamhaus DROP",
                ["c2_server", "malware_delivery"],
            ),
            (
                IndicatorType.IP,
                "194.26.135.84",
                87,
                "Emerging Threats",
                ["port_scanner", "reconnaissance"],
            ),
            (
                IndicatorType.IP,
                "103.149.28.14",
                85,
                "MISP Community Feed",
                ["credential_harvesting", "anomalous_geo"],
            ),
            (
                IndicatorType.DOMAIN,
                "cdn-telemetry-update.evil-c2.example",
                95,
                "SentinelX Threat Cloud",
                ["c2", "powershell_dropper"],
            ),
            (
                IndicatorType.HASH,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                92,
                "VirusTotal Feed",
                ["ransomware", "dropper"],
            ),
            (
                IndicatorType.EMAIL,
                "billing-urgent@paypa1-security-support.example",
                88,
                "PhishTank",
                ["phishing", "bec"],
            ),
        ]
        for ind_type, val, score, src, tags in demo_indicators:
            res = await db.execute(
                select(ThreatIndicator).where(
                    ThreatIndicator.indicator_type == ind_type,
                    ThreatIndicator.value == val,
                )
            )
            if res.scalar_one_or_none() is None:
                db.add(
                    ThreatIndicator(
                        indicator_type=ind_type,
                        value=val,
                        reputation_score=score,
                        source=src,
                        tags=tags,
                        first_seen=now - timedelta(days=14),
                        last_seen=now - timedelta(hours=1),
                    )
                )

        # Skip event/alert seeding if events already exist
        existing_events_count = len(
            (await db.execute(select(SecurityEvent.id).limit(1))).scalars().all()
        )
        if existing_events_count > 0:
            await db.commit()
            return {"status": "already_seeded", "users": len(users_by_email)}

        ssh_src = sources_by_name["prod-ssh-gateway"].id
        win_src = sources_by_name["win-dc-01-security"].id
        edr_src = sources_by_name["edr-endpoint-telemetry"].id
        fw_src = sources_by_name["perimeter-firewall-csv"].id

        events_to_create: List[SecurityEvent] = []

        # A. Normal baseline daytime corporate events across recent days
        normal_users = ["alice.wong", "bob.smith", "david.kim", "elena.rossi", "marcus.j"]
        for day_offset in range(6, 0, -1):
            base_day = (now - timedelta(days=day_offset)).replace(
                hour=14, minute=15, second=0, microsecond=0
            )
            for idx, uname in enumerate(normal_users):
                events_to_create.append(
                    SecurityEvent(
                        source_id=win_src,
                        event_type="login_success",
                        severity=Severity.INFO,
                        timestamp=base_day + timedelta(minutes=idx * 12),
                        source_ip=f"10.20.4.{20 + idx}",
                        dest_ip="10.10.1.10",
                        user_name=uname,
                        raw_data={"EventID": 4624, "TargetUserName": uname},
                        normalized_data={
                            "host": "corp-vpn-01",
                            "message": f"Standard workday SSO authentication for {uname}",
                            "bytes_out": 24576,
                        },
                    )
                )
                events_to_create.append(
                    SecurityEvent(
                        source_id=edr_src,
                        event_type="file_access",
                        severity=Severity.INFO,
                        timestamp=base_day + timedelta(minutes=idx * 12 + 25),
                        source_ip=f"10.20.4.{20 + idx}",
                        dest_ip="10.10.2.50",
                        user_name=uname,
                        raw_data={"action": "read", "share": "\\\\fileserver\\projects"},
                        normalized_data={
                            "host": f"wks-{uname.split('.')[0]}",
                            "message": "Routine project document access",
                            "bytes_out": 65536,
                        },
                    )
                )

        # B. Scenario 1: SSH Brute Force from Tor Exit Node (6 failed logins -> 1 success)
        brute_start = now - timedelta(hours=4)
        brute_events: List[SecurityEvent] = []
        for attempt in range(6):
            ev = SecurityEvent(
                source_id=ssh_src,
                event_type="failed_login",
                severity=Severity.MEDIUM,
                timestamp=brute_start + timedelta(seconds=attempt * 28),
                source_ip="185.220.101.45",
                dest_ip="10.10.0.15",
                user_name="admin",
                raw_data={
                    "raw_line": (
                        f"sshd[4821]: Failed password for invalid user admin "
                        f"from 185.220.101.45 port {54000 + attempt} ssh2"
                    )
                },
                normalized_data={
                    "host": "prod-ssh-gateway-01",
                    "process": "sshd",
                    "dest_port": 22,
                    "message": "Failed SSH password attempt for admin",
                },
            )
            brute_events.append(ev)
            events_to_create.append(ev)

        breach_login = SecurityEvent(
            source_id=ssh_src,
            event_type="login_success",
            severity=Severity.HIGH,
            timestamp=brute_start + timedelta(minutes=3, seconds=10),
            source_ip="185.220.101.45",
            dest_ip="10.10.0.15",
            user_name="admin",
            raw_data={
                "raw_line": "sshd[4899]: Accepted password for admin from 185.220.101.45 port 54112 ssh2"
            },
            normalized_data={
                "host": "prod-ssh-gateway-01",
                "process": "sshd",
                "dest_port": 22,
                "message": "Successful SSH authentication immediately following brute force burst",
            },
        )
        events_to_create.append(breach_login)

        # C. Scenario 2: Impossible Travel (Brazil -> Singapore in 18 minutes)
        travel_t1 = now - timedelta(hours=3, minutes=30)
        events_to_create.append(
            SecurityEvent(
                source_id=win_src,
                event_type="login_success",
                severity=Severity.INFO,
                timestamp=travel_t1,
                source_ip="203.0.113.99",
                dest_ip="10.10.1.10",
                user_name="sarah.chen",
                raw_data={"EventID": 4624, "IpAddress": "203.0.113.99"},
                normalized_data={
                    "host": "sso-idp-01",
                    "message": "SSO login from Sao Paulo, Brazil",
                },
            )
        )
        impossible_ev = SecurityEvent(
            source_id=win_src,
            event_type="login_success",
            severity=Severity.HIGH,
            timestamp=travel_t1 + timedelta(minutes=18),
            source_ip="103.149.28.14",
            dest_ip="10.10.1.10",
            user_name="sarah.chen",
            raw_data={"EventID": 4624, "IpAddress": "103.149.28.14"},
            normalized_data={
                "host": "sso-idp-01",
                "message": "SSO login from Singapore 18 minutes after Sao Paulo session",
            },
        )
        events_to_create.append(impossible_ev)

        # D. Scenario 3: Suspicious Encoded PowerShell Execution & Privilege Escalation
        ps_ev = SecurityEvent(
            source_id=edr_src,
            event_type="process_execution",
            severity=Severity.CRITICAL,
            timestamp=now - timedelta(hours=2, minutes=15),
            source_ip="91.240.118.168",
            dest_ip="10.10.5.42",
            user_name="svc_backup",
            raw_data={
                "EventID": 4688,
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": (
                    "powershell.exe -NoP -W Hidden -EncodedCommand "
                    "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
                ),
            },
            normalized_data={
                "host": "fin-app-srv02",
                "process": "powershell.exe",
                "command": (
                    "powershell.exe -NoP -W Hidden -EncodedCommand "
                    "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
                ),
                "message": "Encoded PowerShell cradle fetching payload from C2 IP 91.240.118.168",
                "bytes_out": 4850000,
            },
        )
        events_to_create.append(ps_ev)

        priv_ev = SecurityEvent(
            source_id=ssh_src,
            event_type="privilege_escalation",
            severity=Severity.CRITICAL,
            timestamp=now - timedelta(hours=2, minutes=5),
            source_ip="185.220.101.45",
            dest_ip="10.10.0.15",
            user_name="admin",
            raw_data={
                "command": "sudo usermod -aG sudo,docker svc_deploy",
            },
            normalized_data={
                "host": "prod-ssh-gateway-01",
                "process": "sudo",
                "command": "sudo usermod -aG sudo,docker svc_deploy",
                "message": "Unauthorized privilege escalation adding svc_deploy to sudoers",
            },
        )
        events_to_create.append(priv_ev)

        # E. Scenario 4: Off-Hours Sensitive File Export (02:30 UTC)
        exfil_ts = (now - timedelta(days=1)).replace(
            hour=2, minute=30, second=0, microsecond=0
        )
        exfil_ev = SecurityEvent(
            source_id=edr_src,
            event_type="database_export",
            severity=Severity.HIGH,
            timestamp=exfil_ts,
            source_ip="45.155.205.233",
            dest_ip="10.10.3.20",
            user_name="db_admin",
            raw_data={"query": "COPY customers TO PROGRAM 'gzip'", "bytes_out": 94371840},
            normalized_data={
                "host": "pg-prod-replica-01",
                "message": "Unusual 90MB off-hours database export at 02:30 UTC",
                "bytes_out": 94371840,
            },
        )
        events_to_create.append(exfil_ev)

        # F. Scenario 5: Network Port Scan from 194.26.135.84
        scan_ev = SecurityEvent(
            source_id=fw_src,
            event_type="port_scan",
            severity=Severity.MEDIUM,
            timestamp=now - timedelta(hours=1, minutes=20),
            source_ip="194.26.135.84",
            dest_ip="10.10.0.10",
            user_name=None,
            raw_data={
                "action": "DENY",
                "scanned_ports": [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080],
            },
            normalized_data={
                "host": "palo-alto-fw01",
                "protocol": "TCP",
                "scanned_ports": [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080],
                "message": "SYN port sweep across 12 infrastructure ports",
            },
        )
        events_to_create.append(scan_ev)

        for ev in events_to_create:
            db.add(ev)
        await db.flush()

        # Train and persist IsolationForest model on seeded telemetry
        anomaly_detector.train_on_historical_events(events_to_create, save=True)

        # Run rule-based detection + ML anomaly detection to populate Alerts
        detections = threat_detector.evaluate_events(events_to_create, historical_events=[])
        anomalies = anomaly_detector.detect_anomalies(events_to_create, historical_events=[])
        anomaly_map = {item["event"].id: item for item in anomalies}

        analyst_id = users_by_email["analyst@sentinelx.io"].id
        admin_id = users_by_email["admin@sentinelx.io"].id

        created_alerts: List[Alert] = []
        alerted_events = set()
        for idx, det in enumerate(detections):
            anom = anomaly_map.get(det.event.id)
            anom_score = anom["anomaly_score"] if anom else 0.0
            score = risk_scorer.calculate_risk_score(
                event=det.event,
                rule_key=det.rule_key,
                event_frequency=det.event_frequency,
                anomaly_score=anom_score,
            )
            al = Alert(
                event_id=det.event.id,
                rule_name=det.rule_name,
                severity=det.severity,
                risk_score=score,
                mitre_tactic=det.mitre_tactic,
                mitre_technique=det.mitre_technique,
                status=AlertStatus.INVESTIGATING if idx < 2 else AlertStatus.NEW,
                assigned_to=analyst_id if idx < 2 else None,
                created_at=det.event.timestamp,
            )
            if idx == 0:
                al.ai_explanation = ai_assistant.generate_alert_explanation(al, det.event)
            db.add(al)
            created_alerts.append(al)
            alerted_events.add(det.event.id)

        ml_mitre = get_mitre_mapping("ml_behavioral_anomaly")
        for anom in anomalies:
            ev = anom["event"]
            if ev.id in alerted_events:
                continue
            score = risk_scorer.calculate_risk_score(
                event=ev,
                rule_key="ml_behavioral_anomaly",
                event_frequency=1,
                anomaly_score=anom["anomaly_score"],
            )
            al = Alert(
                event_id=ev.id,
                rule_name=ml_mitre["rule_name"],
                severity=ml_mitre["severity"],
                risk_score=score,
                mitre_tactic=ml_mitre["tactic"],
                mitre_technique=ml_mitre["technique"],
                status=AlertStatus.NEW,
                created_at=ev.timestamp,
            )
            db.add(al)
            created_alerts.append(al)

        await db.flush()

        # 4. Seed Sample Incidents & Response Actions
        inc1 = Incident(
            title="SSH Brute Force & Privilege Escalation on prod-ssh-gateway-01",
            description=(
                "Tor exit node 185.220.101.45 conducted a credential brute-force burst "
                "against 'admin', followed by successful authentication and unauthorized sudoers modification."
            ),
            severity=Severity.CRITICAL,
            status=IncidentStatus.CONTAINED,
            assigned_to=analyst_id,
        )
        inc2 = Incident(
            title="Suspicious Encoded PowerShell C2 Cradle on fin-app-srv02",
            description=(
                "Service account svc_backup executed hidden encoded PowerShell communicating "
                "with known malicious C2 IP 91.240.118.168."
            ),
            severity=Severity.CRITICAL,
            status=IncidentStatus.INVESTIGATING,
            assigned_to=admin_id,
        )
        db.add(inc1)
        db.add(inc2)
        await db.flush()

        for ev in [brute_events[-1], breach_login, priv_ev]:
            db.add(IncidentEvent(incident_id=inc1.id, event_id=ev.id))
        db.add(IncidentEvent(incident_id=inc2.id, event_id=ps_ev.id))

        db.add(
            ResponseAction(
                incident_id=inc1.id,
                action_type="block_ip",
                target="185.220.101.45",
                parameters={"duration_hours": 72, "reason": "SSH brute force + breach"},
                status=ResponseActionStatus.EXECUTED,
                approved_by=admin_id,
                executed_at=now - timedelta(hours=1),
                result={
                    "success": True,
                    "action": "block_ip",
                    "target": "185.220.101.45",
                    "message": "Added perimeter deny rule for IP 185.220.101.45 for 72h.",
                },
            )
        )
        db.add(
            ResponseAction(
                incident_id=inc2.id,
                action_type="isolate_host",
                target="fin-app-srv02",
                parameters={"allow_edr_channel": True},
                status=ResponseActionStatus.PENDING,
            )
        )

        await db.commit()
        summary = {
            "status": "seeded",
            "users": len(users_by_email),
            "log_sources": len(sources_by_name),
            "threat_indicators": len(demo_indicators),
            "security_events": len(events_to_create),
            "alerts": len(created_alerts),
            "incidents": 2,
        }
        logger.info("Seed complete: %s", summary)
        return summary
    except Exception:
        await db.rollback()
        raise
    finally:
        if owns_session:
            await db.close()


async def _main() -> None:
    await init_db()
    result = await seed_database()
    print(f"SentinelX seed result: {result}")


if __name__ == "__main__":
    asyncio.run(_main())
