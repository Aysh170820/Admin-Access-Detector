"""
AdminAccessDetector: top-level orchestrator.

Usage:
    detector = AdminAccessDetector()
    detector.add_channel(FileAlertChannel("logs/alerts.jsonl"))
    report = detector.run(users)
    report.print_detailed()
"""
from .engine.policy_engine import PolicyEngine
from .engine.lmj_detector import LMJDetector
from .engine.risk_scorer import compute_risk_score, classify_risk
from .alerts.alert_manager import AlertManager, AlertChannel
from .reports.audit_report import AuditReport
from .models.user import User
from .models.policy import PolicyViolation


class AdminAccessDetector:
    def __init__(
        self,
        custom_policies: list = None,
        alert_channels: list[AlertChannel] = None,
    ):
        self.policy_engine = PolicyEngine(custom_policies)
        self.lmj_detector = LMJDetector()
        self.alert_manager = AlertManager(channels=alert_channels)

    def add_channel(self, channel: AlertChannel):
        self.alert_manager.add_channel(channel)

    def run(self, users: list[User]) -> AuditReport:
        # 1. Sync lifecycle states (JOINER / MOVER / LEAVER / STABLE)
        self.lmj_detector.sync_lifecycle_states(users)

        # 2. Evaluate policies
        violation_map: dict[str, list[PolicyViolation]] = {}
        for user in users:
            policy_violations = self.policy_engine.evaluate_user(user)
            lmj_violations = self.lmj_detector.get_lmj_violations(user)

            # Deduplicate by policy_id
            seen = set()
            combined = []
            for v in policy_violations + lmj_violations:
                if v.policy_id not in seen:
                    seen.add(v.policy_id)
                    combined.append(v)

            violation_map[user.user_id] = combined

        # 3. Score risk
        risk_map = {}
        for user in users:
            violations = violation_map[user.user_id]
            score = compute_risk_score(user, violations)
            level = classify_risk(score)
            user.risk_score = score
            risk_map[user.user_id] = (score, level)

        # 4. Dispatch alerts
        alerts = self.alert_manager.process_results(violation_map, risk_map)

        # 5. Return audit report
        return AuditReport(users=users, alerts=alerts)
