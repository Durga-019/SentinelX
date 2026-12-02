import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from app.models.security_event import Severity
from app.schemas.event import SecurityEventCreate

_SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SSH_USER_RE = re.compile(
    r"(?:for\s+(?:invalid\s+user\s+)?|user[=:\s]+)(?P<user>[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_PORT_RE = re.compile(r"\b(?:port|dpt)[=:\s]+(?P<port>\d{1,5})\b", re.IGNORECASE)

_SEVERITY_ALIASES: Dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "emerg": Severity.CRITICAL,
    "emergency": Severity.CRITICAL,
    "alert": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "err": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "warn": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "notice": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "debug": Severity.INFO,
}

_WINDOWS_EVENT_MAP: Dict[int, Tuple[str, Severity]] = {
    4624: ("login_success", Severity.INFO),
    4625: ("failed_login", Severity.MEDIUM),
    4648: ("explicit_credential_logon", Severity.MEDIUM),
    4672: ("privilege_escalation", Severity.HIGH),
    4688: ("process_execution", Severity.LOW),
    4697: ("service_installed", Severity.HIGH),
    4698: ("scheduled_task_created", Severity.MEDIUM),
    4720: ("account_created", Severity.MEDIUM),
    4728: ("privilege_escalation", Severity.HIGH),
    4732: ("privilege_escalation", Severity.HIGH),
    1102: ("audit_log_cleared", Severity.CRITICAL),
}


class LogParser:
    """Multi-format security log parser and schema normalizer."""

    def normalize_severity(self, value: Any, default: Severity = Severity.INFO) -> Severity:
        if isinstance(value, Severity):
            return value
        if value is None:
            return default
        key = str(value).strip().lower()
        return _SEVERITY_ALIASES.get(key, default)

    def parse_timestamp(self, value: Any) -> datetime:
        """Parse timestamps in ISO-8601, Unix epoch, or syslog formats into UTC."""
        if isinstance(value, datetime):
            return (
                value.replace(tzinfo=timezone.utc)
                if value.tzinfo is None
                else value.astimezone(timezone.utc)
            )
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return datetime.now(timezone.utc)
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(text)
                return (
                    dt.replace(tzinfo=timezone.utc)
                    if dt.tzinfo is None
                    else dt.astimezone(timezone.utc)
                )
            except ValueError:
                pass
            # Try syslog timestamp e.g. "Nov 28 14:02:11"
            try:
                now_year = datetime.now(timezone.utc).year
                dt = datetime.strptime(f"{now_year} {text}", "%Y %b %d %H:%M:%S")
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)

    def parse_batch(
        self,
        entries: Iterable[Union[Dict[str, Any], str, SecurityEventCreate]],
        source_type: str = "json",
    ) -> List[Dict[str, Any]]:
        """Parse and normalize a batch of heterogeneous log entries."""
        return [self.parse_entry(item, source_type=source_type) for item in entries]

    def parse_entry(
        self,
        entry: Union[Dict[str, Any], str, SecurityEventCreate],
        source_type: str = "json",
    ) -> Dict[str, Any]:
        """Normalize a single log entry from JSON, syslog, CSV, or Windows Event."""
        if isinstance(entry, SecurityEventCreate):
            ts = self.parse_timestamp(entry.timestamp)
            norm = dict(entry.normalized_data or {})
            norm.setdefault("event_type", entry.event_type)
            norm.setdefault("severity", entry.severity.value)
            return {
                "source_id": entry.source_id,
                "event_type": entry.event_type,
                "severity": entry.severity,
                "timestamp": ts,
                "source_ip": entry.source_ip,
                "dest_ip": entry.dest_ip,
                "user_name": entry.user_name,
                "raw_data": dict(entry.raw_data or {}),
                "normalized_data": norm,
            }

        if isinstance(entry, str):
            stripped = entry.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    parsed_json = json.loads(stripped)
                    if isinstance(parsed_json, dict):
                        return self._parse_dict(parsed_json, source_type=source_type)
                except json.JSONDecodeError:
                    pass
            fmt = source_type.lower()
            if fmt == "csv" or ("," in stripped and not _SYSLOG_RE.match(stripped)):
                return self._parse_csv_line(stripped)
            return self._parse_syslog_line(stripped)

        if isinstance(entry, dict):
            return self._parse_dict(entry, source_type=source_type)

        raise ValueError(f"Unsupported log entry type: {type(entry).__name__}")

    def _parse_dict(self, data: Dict[str, Any], source_type: str) -> Dict[str, Any]:
        if source_type.lower() in {"windows", "windows_event", "winlog"} or (
            "EventID" in data or "event_id" in data and "Channel" in data
        ):
            return self._parse_windows_event(data)

        if "raw_syslog" in data and isinstance(data["raw_syslog"], str):
            parsed = self._parse_syslog_line(data["raw_syslog"])
            parsed["raw_data"].update(data)
            return parsed

        ts = self.parse_timestamp(
            data.get("timestamp")
            or data.get("@timestamp")
            or data.get("time")
            or data.get("created_at")
        )
        raw_msg = str(
            data.get("message") or data.get("msg") or data.get("description") or ""
        )
        command = str(
            data.get("command")
            or data.get("command_line")
            or data.get("process_command_line")
            or ""
        )
        event_type = str(
            data.get("event_type")
            or data.get("action")
            or data.get("type")
            or self._infer_event_type(f"{raw_msg} {command}")
        ).lower()

        default_sev = self._infer_severity(event_type, f"{raw_msg} {command}")
        severity = self.normalize_severity(data.get("severity") or data.get("level"), default_sev)

        source_ip = (
            data.get("source_ip")
            or data.get("src_ip")
            or data.get("client_ip")
            or data.get("ip")
        )
        dest_ip = (
            data.get("dest_ip")
            or data.get("dst_ip")
            or data.get("destination_ip")
            or data.get("target_ip")
        )
        user_name = (
            data.get("user_name")
            or data.get("username")
            or data.get("user")
            or data.get("account")
        )

        normalized_data: Dict[str, Any] = dict(data.get("normalized_data") or {})
        for key in (
            "message",
            "host",
            "hostname",
            "process",
            "command",
            "command_line",
            "dest_port",
            "port",
            "scanned_ports",
            "protocol",
            "status",
            "bytes_out",
            "bytes_in",
            "data_volume_kb",
            "file_path",
            "country",
        ):
            if key in data and data[key] is not None and key not in normalized_data:
                normalized_data[key] = data[key]

        normalized_data.setdefault("format", source_type)
        normalized_data.setdefault("event_type", event_type)
        if raw_msg and "message" not in normalized_data:
            normalized_data["message"] = raw_msg
        if command and "command" not in normalized_data:
            normalized_data["command"] = command

        return {
            "source_id": data.get("source_id"),
            "event_type": event_type[:100],
            "severity": severity,
            "timestamp": ts,
            "source_ip": str(source_ip)[:45] if source_ip else None,
            "dest_ip": str(dest_ip)[:45] if dest_ip else None,
            "user_name": str(user_name)[:255] if user_name else None,
            "raw_data": dict(data.get("raw_data") or data),
            "normalized_data": normalized_data,
        }

    def _parse_windows_event(self, data: Dict[str, Any]) -> Dict[str, Any]:
        event_id_raw = data.get("EventID") or data.get("event_id") or 0
        try:
            event_id = int(event_id_raw)
        except (TypeError, ValueError):
            event_id = 0

        mapped_type, mapped_sev = _WINDOWS_EVENT_MAP.get(
            event_id, ("windows_security_event", Severity.INFO)
        )
        event_data = data.get("EventData") if isinstance(data.get("EventData"), dict) else data
        user_name = (
            event_data.get("TargetUserName")
            or event_data.get("SubjectUserName")
            or data.get("user_name")
            or data.get("User")
        )
        source_ip = (
            event_data.get("IpAddress")
            or data.get("source_ip")
            or event_data.get("SourceNetworkAddress")
        )
        if source_ip in {"-", "::1", ""}:
            source_ip = "127.0.0.1" if source_ip == "::1" else None

        command = str(
            event_data.get("CommandLine")
            or event_data.get("NewProcessName")
            or data.get("CommandLine")
            or ""
        )
        message = str(data.get("Message") or data.get("message") or "")
        severity = self.normalize_severity(data.get("Level") or data.get("severity"), mapped_sev)
        ts = self.parse_timestamp(
            data.get("TimeCreated") or data.get("timestamp") or data.get("@timestamp")
        )

        normalized = {
            "format": "windows_event",
            "windows_event_id": event_id,
            "channel": data.get("Channel", "Security"),
            "host": data.get("Computer") or event_data.get("WorkstationName"),
            "process": event_data.get("NewProcessName") or event_data.get("ProcessName"),
            "command": command or None,
            "message": message or f"Windows Event ID {event_id}",
        }
        return {
            "source_id": data.get("source_id"),
            "event_type": mapped_type,
            "severity": severity,
            "timestamp": ts,
            "source_ip": str(source_ip)[:45] if source_ip else None,
            "dest_ip": data.get("dest_ip"),
            "user_name": str(user_name)[:255] if user_name else None,
            "raw_data": data,
            "normalized_data": normalized,
        }

    def _parse_syslog_line(self, line: str) -> Dict[str, Any]:
        match = _SYSLOG_RE.match(line)
        if match:
            ts = self.parse_timestamp(match.group("ts"))
            host = match.group("host")
            proc = match.group("proc")
            pid = match.group("pid")
            msg = match.group("msg")
        else:
            ts = datetime.now(timezone.utc)
            host = None
            proc = "syslog"
            pid = None
            msg = line

        ips = _IP_RE.findall(msg)
        source_ip = ips[0] if len(ips) >= 1 else None
        dest_ip = ips[1] if len(ips) >= 2 else None
        user_match = _SSH_USER_RE.search(msg)
        user_name = user_match.group("user") if user_match else None
        port_match = _PORT_RE.search(msg)
        dest_port = int(port_match.group("port")) if port_match else None

        event_type = self._infer_event_type(f"{proc} {msg}")
        severity = self._infer_severity(event_type, msg)

        return {
            "source_id": None,
            "event_type": event_type,
            "severity": severity,
            "timestamp": ts,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "user_name": user_name,
            "raw_data": {"raw_line": line},
            "normalized_data": {
                "format": "syslog",
                "host": host,
                "process": proc,
                "pid": pid,
                "dest_port": dest_port,
                "message": msg,
            },
        }

    def _parse_csv_line(self, line: str) -> Dict[str, Any]:
        reader = csv.reader(io.StringIO(line))
        fields = next(reader, [])
        # Expected positional order: timestamp,event_type,severity,source_ip,dest_ip,user_name,message
        ts = self.parse_timestamp(fields[0] if len(fields) > 0 else None)
        event_type = (fields[1].strip().lower() if len(fields) > 1 and fields[1].strip() else "csv_event")
        severity = self.normalize_severity(fields[2] if len(fields) > 2 else None)
        source_ip = fields[3].strip() if len(fields) > 3 and fields[3].strip() else None
        dest_ip = fields[4].strip() if len(fields) > 4 and fields[4].strip() else None
        user_name = fields[5].strip() if len(fields) > 5 and fields[5].strip() else None
        message = ",".join(fields[6:]).strip() if len(fields) > 6 else line

        return {
            "source_id": None,
            "event_type": event_type[:100],
            "severity": severity,
            "timestamp": ts,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "user_name": user_name,
            "raw_data": {"raw_csv": line, "columns": fields},
            "normalized_data": {
                "format": "csv",
                "message": message,
            },
        }

    @staticmethod
    def _infer_event_type(text: str) -> str:
        lower = text.lower()
        if any(k in lower for k in ("failed password", "authentication failure", "invalid user", "failed login")):
            return "failed_login"
        if any(k in lower for k in ("accepted password", "accepted publickey", "session opened", "login success")):
            return "login_success"
        if any(k in lower for k in ("sudo:", "privilege", "usermod", "administrators")):
            return "privilege_escalation"
        if any(k in lower for k in ("port scan", "syn scan", "nmap", "portsweep")):
            return "port_scan"
        if any(k in lower for k in ("powershell", "cmd.exe", "bash -i", "exec", "process")):
            return "process_execution"
        if any(k in lower for k in ("file_access", "downloaded", "exfil", "scp ", "sftp")):
            return "file_access"
        return "system_event"

    @staticmethod
    def _infer_severity(event_type: str, text: str) -> Severity:
        lower = text.lower()
        if any(k in lower for k in ("critical", "mimikatz", "ransom", "audit_log_cleared")):
            return Severity.CRITICAL
        if event_type in {"privilege_escalation", "suspicious_process"} or any(
            k in lower for k in ("encodedcommand", "powershell -enc", "reverse shell")
        ):
            return Severity.HIGH
        if event_type in {"failed_login", "port_scan"}:
            return Severity.MEDIUM
        if event_type in {"login_success", "file_access"}:
            return Severity.INFO
        return Severity.LOW


log_parser = LogParser()
