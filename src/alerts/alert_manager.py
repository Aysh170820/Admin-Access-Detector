"""
Alert manager: routes violations to the appropriate alert channels.

Supports: console, log file, email (SMTP), webhook (Slack/Teams/generic).
"""
import json
import logging
import smtplib
import urllib.request
from abc import ABC, abstractmethod
from datetime import datetime
from email.mime.text import MIMEText
from pathlib import Path
from typing import Optional

from ..models.policy import PolicyViolation, PolicySeverity, PolicyAction
from ..models.user import RiskLevel


logger = logging.getLogger("admin_access_detector.alerts")


# ---------------------------------------------------------------------------
# Base channel
# ---------------------------------------------------------------------------

class AlertChannel(ABC):
    @abstractmethod
    def send(self, alert: "Alert") -> bool:
        ...


# ---------------------------------------------------------------------------
# Alert data class
# ---------------------------------------------------------------------------

class Alert:
    def __init__(
        self,
        user_id: str,
        username: str,
        violations: list[PolicyViolation],
        risk_score: int,
        risk_level: RiskLevel,
    ):
        self.user_id = user_id
        self.username = username
        self.violations = violations
        self.risk_score = risk_score
        self.risk_level = risk_level
        self.timestamp = datetime.now().isoformat()
        self.alert_id = f"ALT-{user_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    @property
    def highest_severity(self) -> PolicySeverity:
        order = [
            PolicySeverity.CRITICAL,
            PolicySeverity.VIOLATION,
            PolicySeverity.WARNING,
            PolicySeverity.INFO,
        ]
        for sev in order:
            if any(v.severity == sev for v in self.violations):
                return sev
        return PolicySeverity.INFO

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "user_id": self.user_id,
            "username": self.username,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "highest_severity": self.highest_severity.value,
            "violation_count": len(self.violations),
            "violations": [
                {
                    "policy_id": v.policy_id,
                    "policy_name": v.policy_name,
                    "severity": v.severity.value,
                    "recommended_action": v.recommended_action.value,
                    "description": v.description,
                    "evidence": v.evidence,
                }
                for v in self.violations
            ],
        }

    def to_text(self) -> str:
        lines = [
            f"{'='*60}",
            f"SECURITY ALERT  [{self.highest_severity.value.upper()}]",
            f"Alert ID : {self.alert_id}",
            f"Time     : {self.timestamp}",
            f"User     : {self.username} (ID: {self.user_id})",
            f"Risk     : {self.risk_level.value.upper()} (score {self.risk_score}/100)",
            f"{'='*60}",
        ]
        for i, v in enumerate(self.violations, 1):
            lines += [
                f"[{i}] {v.policy_name}  [{v.severity.value.upper()}]",
                f"    {v.description}",
                f"    Action: {v.recommended_action.value}",
            ]
        lines.append("=" * 60)
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Console channel
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    PolicySeverity.CRITICAL: "\033[91m",  # red
    PolicySeverity.VIOLATION: "\033[93m",  # yellow
    PolicySeverity.WARNING: "\033[94m",   # blue
    PolicySeverity.INFO: "\033[97m",      # white
}
RESET = "\033[0m"


class ConsoleAlertChannel(AlertChannel):
    def send(self, alert: Alert) -> bool:
        color = SEVERITY_COLORS.get(alert.highest_severity, "")
        print(f"{color}{alert.to_text()}{RESET}")
        return True


# ---------------------------------------------------------------------------
# File / log channel
# ---------------------------------------------------------------------------

class FileAlertChannel(AlertChannel):
    def __init__(self, log_path: str = "logs/alerts.jsonl"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def send(self, alert: Alert) -> bool:
        try:
            with self.log_path.open("a") as f:
                f.write(json.dumps(alert.to_dict()) + "\n")
            return True
        except Exception as exc:
            logger.error("FileAlertChannel error: %s", exc)
            return False


# ---------------------------------------------------------------------------
# Email channel (SMTP)
# ---------------------------------------------------------------------------

class EmailAlertChannel(AlertChannel):
    def __init__(
        self,
        smtp_host: str,
        smtp_port: int,
        sender: str,
        recipients: list[str],
        password: Optional[str] = None,
        use_tls: bool = True,
    ):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.sender = sender
        self.recipients = recipients
        self.password = password
        self.use_tls = use_tls

    def send(self, alert: Alert) -> bool:
        try:
            subject = (
                f"[{alert.highest_severity.value.upper()}] Access Violation — "
                f"{alert.username} (score {alert.risk_score}/100)"
            )
            body = alert.to_text()
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = self.sender
            msg["To"] = ", ".join(self.recipients)

            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                if self.use_tls:
                    server.starttls()
                if self.password:
                    server.login(self.sender, self.password)
                server.sendmail(self.sender, self.recipients, msg.as_string())
            return True
        except Exception as exc:
            logger.error("EmailAlertChannel error: %s", exc)
            return False


# ---------------------------------------------------------------------------
# Webhook channel (Slack / Teams / generic)
# ---------------------------------------------------------------------------

class WebhookAlertChannel(AlertChannel):
    def __init__(self, webhook_url: str, platform: str = "generic"):
        self.webhook_url = webhook_url
        self.platform = platform

    def _build_payload(self, alert: Alert) -> dict:
        if self.platform == "slack":
            return {
                "text": f":warning: *Access Violation* — {alert.username}",
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                f"*:rotating_light: {alert.highest_severity.value.upper()} Alert*\n"
                                f"*User:* {alert.username} | *Risk:* {alert.risk_level.value} ({alert.risk_score}/100)\n"
                                f"*Violations:* {len(alert.violations)}"
                            ),
                        },
                    }
                ],
            }
        # Generic JSON payload
        return alert.to_dict()

    def send(self, alert: Alert) -> bool:
        try:
            payload = json.dumps(self._build_payload(alert)).encode()
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=5)
            return True
        except Exception as exc:
            logger.error("WebhookAlertChannel error: %s", exc)
            return False


# ---------------------------------------------------------------------------
# Alert Manager
# ---------------------------------------------------------------------------

class AlertManager:
    """
    Aggregates violations per user, creates Alert objects, and dispatches
    them to all registered channels based on severity thresholds.
    """

    def __init__(
        self,
        channels: list[AlertChannel] = None,
        min_severity: PolicySeverity = PolicySeverity.WARNING,
    ):
        self.channels: list[AlertChannel] = channels or [ConsoleAlertChannel()]
        self.min_severity = min_severity
        self._severity_order = [
            PolicySeverity.INFO,
            PolicySeverity.WARNING,
            PolicySeverity.VIOLATION,
            PolicySeverity.CRITICAL,
        ]

    def add_channel(self, channel: AlertChannel):
        self.channels.append(channel)

    def _above_threshold(self, severity: PolicySeverity) -> bool:
        return self._severity_order.index(severity) >= self._severity_order.index(self.min_severity)

    def dispatch(self, alert: Alert) -> int:
        """Send alert to all channels. Returns number of successful sends."""
        if not self._above_threshold(alert.highest_severity):
            return 0
        sent = 0
        for channel in self.channels:
            try:
                if channel.send(alert):
                    sent += 1
            except Exception as exc:
                logger.error("Channel %s failed: %s", type(channel).__name__, exc)
        return sent

    def process_results(
        self,
        violation_map: dict,      # user_id -> list[PolicyViolation]
        risk_map: dict,            # user_id -> (score, RiskLevel)
    ) -> list[Alert]:
        """Build and dispatch alerts for all users with violations."""
        alerts = []
        for user_id, violations in violation_map.items():
            if not violations:
                continue
            score, level = risk_map.get(user_id, (0, RiskLevel.LOW))
            username = violations[0].username
            alert = Alert(
                user_id=user_id,
                username=username,
                violations=violations,
                risk_score=score,
                risk_level=level,
            )
            self.dispatch(alert)
            alerts.append(alert)
        return alerts
