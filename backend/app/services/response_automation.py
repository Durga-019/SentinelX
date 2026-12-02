from datetime import datetime, timezone
import logging
from typing import Any, Dict

from app.models.response_action import ResponseAction, ResponseActionStatus

logger = logging.getLogger("sentinelx.soar")

SUPPORTED_RESPONSE_ACTIONS = {
    "block_ip",
    "disable_account",
    "isolate_host",
    "kill_process",
}


class ResponseAutomationService:
    """Mock SOAR response automation executor with structured audit logging."""

    def execute_action(self, action: ResponseAction) -> Dict[str, Any]:
        """Execute an approved containment action and update its status/result."""
        action_type = (action.action_type or "").strip().lower()
        target = (action.target or "").strip()
        executed_at = datetime.now(timezone.utc)

        if action_type not in SUPPORTED_RESPONSE_ACTIONS:
            result = {
                "success": False,
                "error": f"Unsupported action_type '{action.action_type}'.",
                "supported_actions": sorted(SUPPORTED_RESPONSE_ACTIONS),
            }
            action.status = ResponseActionStatus.FAILED
            action.executed_at = executed_at
            action.result = result
            logger.error(
                "SOAR action failed | id=%s type=%s target=%s reason=unsupported_action",
                action.id,
                action.action_type,
                action.target,
            )
            return result

        if not target:
            result = {
                "success": False,
                "error": "Target cannot be empty for automated response execution.",
            }
            action.status = ResponseActionStatus.FAILED
            action.executed_at = executed_at
            action.result = result
            logger.error(
                "SOAR action failed | id=%s type=%s reason=empty_target",
                action.id,
                action_type,
            )
            return result

        handlers = {
            "block_ip": self._exec_block_ip,
            "disable_account": self._exec_disable_account,
            "isolate_host": self._exec_isolate_host,
            "kill_process": self._exec_kill_process,
        }
        result = handlers[action_type](target, action.parameters or {})
        action.status = ResponseActionStatus.EXECUTED
        action.executed_at = executed_at
        action.result = result

        logger.info(
            "SOAR action executed | id=%s incident_id=%s type=%s target=%s approved_by=%s",
            action.id,
            action.incident_id,
            action_type,
            target,
            action.approved_by,
        )
        return result

    @staticmethod
    def _exec_block_ip(target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        duration = parameters.get("duration_hours", 24)
        return {
            "success": True,
            "action": "block_ip",
            "target": target,
            "firewall_rule_id": f"fw-deny-{abs(hash(target)) % 100000}",
            "duration_hours": duration,
            "message": f"Added perimeter deny rule for IP {target} for {duration}h.",
        }

    @staticmethod
    def _exec_disable_account(target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        revoke_sessions = parameters.get("revoke_sessions", True)
        return {
            "success": True,
            "action": "disable_account",
            "target": target,
            "sessions_revoked": bool(revoke_sessions),
            "message": f"Disabled identity account '{target}' and revoked active tokens.",
        }

    @staticmethod
    def _exec_isolate_host(target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        allow_edr = parameters.get("allow_edr_channel", True)
        return {
            "success": True,
            "action": "isolate_host",
            "target": target,
            "edr_channel_preserved": bool(allow_edr),
            "message": f"Network-isolated host '{target}' via EDR quarantine policy.",
        }

    @staticmethod
    def _exec_kill_process(target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        host = parameters.get("host", "unspecified-host")
        return {
            "success": True,
            "action": "kill_process",
            "target": target,
            "host": host,
            "message": f"Terminated process '{target}' on host '{host}'.",
        }


response_automation = ResponseAutomationService()
