"""
Audit report generator: produces human-readable and JSON audit summaries.
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from ..alerts.alert_manager import Alert
from ..models.policy import PolicySeverity
from ..models.user import User, RiskLevel


class AuditReport:
    def __init__(self, users: list[User], alerts: list[Alert]):
        self.users = users
        self.alerts = alerts
        self.generated_at = datetime.now().isoformat()
        self._alert_map = {a.user_id: a for a in alerts}

    # ------------------------------------------------------------------
    # Summary stats
    # ------------------------------------------------------------------

    def summary(self) -> dict:
        total = len(self.users)
        flagged = len(self.alerts)
        by_severity = {s.value: 0 for s in PolicySeverity}
        by_risk = {r.value: 0 for r in RiskLevel}

        for alert in self.alerts:
            by_severity[alert.highest_severity.value] += 1
            by_risk[alert.risk_level.value] += 1

        return {
            "generated_at": self.generated_at,
            "total_users_audited": total,
            "users_with_violations": flagged,
            "clean_users": total - flagged,
            "violation_rate_pct": round(flagged / total * 100, 1) if total else 0,
            "by_severity": by_severity,
            "by_risk_level": by_risk,
        }

    # ------------------------------------------------------------------
    # Console report
    # ------------------------------------------------------------------

    def print_summary(self):
        s = self.summary()
        print("\n" + "=" * 70)
        print(f"  ADMIN ACCESS DETECTOR — AUDIT REPORT")
        print(f"  Generated: {s['generated_at']}")
        print("=" * 70)
        print(f"  Users audited      : {s['total_users_audited']}")
        print(f"  Violations found   : {s['users_with_violations']}")
        print(f"  Clean accounts     : {s['clean_users']}")
        print(f"  Violation rate     : {s['violation_rate_pct']}%")
        print()
        print("  By Severity:")
        for sev, count in s["by_severity"].items():
            if count:
                bar = "█" * count
                print(f"    {sev:<12} {bar} ({count})")
        print()
        print("  By Risk Level:")
        for risk, count in s["by_risk_level"].items():
            if count:
                bar = "█" * count
                print(f"    {risk:<12} {bar} ({count})")
        print("=" * 70 + "\n")

    def print_detailed(self):
        self.print_summary()
        if not self.alerts:
            print("  No violations detected.\n")
            return
        print("  FLAGGED USERS:\n")
        sorted_alerts = sorted(self.alerts, key=lambda a: a.risk_score, reverse=True)
        for alert in sorted_alerts:
            print(alert.to_text())

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def to_json(self) -> str:
        data = {
            "summary": self.summary(),
            "alerts": [a.to_dict() for a in self.alerts],
        }
        return json.dumps(data, indent=2)

    def save_json(self, path: str = "logs/audit_report.json"):
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.to_json())
        print(f"Audit report saved → {out.resolve()}")

    def save_csv(self, path: str = "logs/audit_report.csv"):
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        rows = ["user_id,username,risk_score,risk_level,violation_count,severities,policy_ids"]
        for alert in self.alerts:
            sevs = "|".join(v.severity.value for v in alert.violations)
            pids = "|".join(v.policy_id for v in alert.violations)
            rows.append(
                f"{alert.user_id},{alert.username},{alert.risk_score},"
                f"{alert.risk_level.value},{len(alert.violations)},{sevs},{pids}"
            )
        out.write_text("\n".join(rows))
        print(f"CSV report saved → {out.resolve()}")
