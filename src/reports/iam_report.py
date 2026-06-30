"""
IAM Audit Report — console, JSON, and CSV output.
"""
import json
from datetime import datetime
from pathlib import Path

from ..models.iam_identity import IAMIdentity, PrivilegeLevel
from ..models.policy import PolicyViolation, PolicySeverity
from ..alerts.alert_manager import Alert


RISK_COLOR = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[93m",
    "MEDIUM":   "\033[94m",
    "LOW":      "\033[92m",
}
RESET = "\033[0m"
BOLD  = "\033[1m"


class IAMAuditReport:
    def __init__(
        self,
        identities: list[IAMIdentity],
        violation_map: dict[str, list[PolicyViolation]],
        score_map: dict[str, tuple[int, str]],   # user_id → (score, risk_band)
    ):
        self.identities = identities
        self.violation_map = violation_map
        self.score_map = score_map
        self.generated_at = datetime.now().isoformat()

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(self) -> dict:
        total = len(self.identities)
        flagged = sum(1 for v in self.violation_map.values() if v)
        by_severity = {s.value: 0 for s in PolicySeverity}
        by_risk = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        by_privilege = {p.value: 0 for p in PrivilegeLevel}

        for uid, violations in self.violation_map.items():
            for v in violations:
                by_severity[v.severity.value] += 1

        for uid, (score, band) in self.score_map.items():
            by_risk[band] += 1

        for identity in self.identities:
            by_privilege[identity.privilege_level.value] += 1

        return {
            "generated_at": self.generated_at,
            "account_id": self.identities[0].account_id if self.identities else "unknown",
            "total_users": total,
            "flagged_users": flagged,
            "clean_users": total - flagged,
            "violation_rate_pct": round(flagged / total * 100, 1) if total else 0,
            "total_violations": sum(len(v) for v in self.violation_map.values()),
            "by_severity": by_severity,
            "by_risk_band": by_risk,
            "by_privilege_level": by_privilege,
        }

    # ------------------------------------------------------------------
    # Console output
    # ------------------------------------------------------------------

    def print_summary(self):
        s = self.summary()
        print(f"\n{BOLD}{'='*70}{RESET}")
        print(f"{BOLD}  AWS IAM ACCESS DETECTOR — AUDIT REPORT{RESET}")
        print(f"  Account  : {s['account_id']}")
        print(f"  Generated: {s['generated_at']}")
        print(f"{'='*70}{RESET}")
        print(f"  IAM Users Audited  : {s['total_users']}")
        print(f"  Flagged            : {s['flagged_users']}")
        print(f"  Clean              : {s['clean_users']}")
        print(f"  Violation Rate     : {s['violation_rate_pct']}%")
        print(f"  Total Violations   : {s['total_violations']}")
        print()

        print(f"  {BOLD}Risk Bands:{RESET}")
        for band in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = s["by_risk_band"][band]
            if count:
                bar = "█" * count
                color = RISK_COLOR.get(band, "")
                print(f"    {color}{band:<12} {bar} ({count}){RESET}")

        print(f"\n  {BOLD}Privilege Levels:{RESET}")
        for level, count in s["by_privilege_level"].items():
            if count:
                print(f"    {level:<16} {'█' * count} ({count})")

        print(f"\n  {BOLD}Violations by Severity:{RESET}")
        for sev, count in s["by_severity"].items():
            if count:
                print(f"    {sev:<12} {'█' * count} ({count})")
        print(f"{'='*70}\n")

    def print_identity_scores(self):
        """Print an identity score card for every user, sorted by score."""
        sorted_ids = sorted(
            self.identities,
            key=lambda i: self.score_map.get(i.user_id, (0, "LOW"))[0],
            reverse=True,
        )
        print(f"\n{BOLD}  IDENTITY SCORE CARD{RESET}")
        print(f"  {'User':<25} {'Privilege':<14} {'Score':>6}  {'Risk':<10}  {'Violations':>10}  Policies")
        print(f"  {'-'*80}")
        for identity in sorted_ids:
            score, band = self.score_map.get(identity.user_id, (0, "LOW"))
            viols = len(self.violation_map.get(identity.user_id, []))
            color = RISK_COLOR.get(band, "")
            policies = ", ".join(p.policy_name for p in identity.all_policies[:3])
            if len(identity.all_policies) > 3:
                policies += f" +{len(identity.all_policies)-3} more"
            print(
                f"  {color}{identity.username:<25} {identity.privilege_level.value:<14} "
                f"{score:>6}  {band:<10}  {viols:>10}  {policies}{RESET}"
            )
        print()

    def print_violations(self):
        """Print all violations grouped by user, highest risk first."""
        flagged = [
            i for i in self.identities
            if self.violation_map.get(i.user_id)
        ]
        flagged.sort(
            key=lambda i: self.score_map.get(i.user_id, (0, ""))[0],
            reverse=True,
        )
        for identity in flagged:
            score, band = self.score_map.get(identity.user_id, (0, "LOW"))
            color = RISK_COLOR.get(band, "")
            violations = self.violation_map[identity.user_id]
            print(f"{color}{'='*65}{RESET}")
            print(f"{color}{BOLD}  {identity.username}  |  {band} (score {score}/100){RESET}")
            print(f"  ARN      : {identity.arn}")
            print(f"  Privilege: {identity.privilege_level.value}")
            print(f"  MFA      : {'YES' if identity.mfa_enabled else 'NO'}")
            print(f"  Keys     : {len(identity.active_access_keys)} active")
            print(f"  Policies : {', '.join(p.policy_name for p in identity.all_policies)}")
            print()
            for i, v in enumerate(violations, 1):
                sev_color = RISK_COLOR.get(v.severity.value.upper(), "")
                print(f"  {sev_color}[{i}] [{v.policy_id}] {v.policy_name}  [{v.severity.value.upper()}]{RESET}")
                print(f"      {v.description}")
                print(f"      Action: {v.recommended_action.value}")
            print(f"{color}{'='*65}{RESET}\n")

    def print_full(self):
        self.print_summary()
        self.print_identity_scores()
        self.print_violations()

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def to_dict(self) -> dict:
        def identity_dict(i: IAMIdentity) -> dict:
            score, band = self.score_map.get(i.user_id, (0, "LOW"))
            return {
                "user_id": i.user_id,
                "username": i.username,
                "arn": i.arn,
                "account_id": i.account_id,
                "privilege_level": i.privilege_level.value,
                "identity_score": score,
                "risk_band": band,
                "mfa_enabled": i.mfa_enabled,
                "console_access": i.console_access,
                "active_access_keys": len(i.active_access_keys),
                "policies": [p.policy_name for p in i.all_policies],
                "tags": i.tags,
                "violations": [
                    {
                        "policy_id": v.policy_id,
                        "policy_name": v.policy_name,
                        "severity": v.severity.value,
                        "action": v.recommended_action.value,
                        "description": v.description,
                        "evidence": v.evidence,
                    }
                    for v in self.violation_map.get(i.user_id, [])
                ],
            }

        return {
            "summary": self.summary(),
            "identities": [identity_dict(i) for i in self.identities],
        }

    def save_json(self, path: str = "logs/iam_audit_report.json"):
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2, default=str))
        print(f"JSON report saved → {out.resolve()}")

    def save_csv(self, path: str = "logs/iam_audit_report.csv"):
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        rows = [
            "username,arn,privilege_level,identity_score,risk_band,"
            "mfa_enabled,console_access,active_keys,policies,violation_count,violation_ids"
        ]
        for i in self.identities:
            score, band = self.score_map.get(i.user_id, (0, "LOW"))
            viols = self.violation_map.get(i.user_id, [])
            rows.append(
                f"{i.username},{i.arn},{i.privilege_level.value},{score},{band},"
                f"{i.mfa_enabled},{i.console_access},{len(i.active_access_keys)},"
                f"\"{' | '.join(p.policy_name for p in i.all_policies)}\","
                f"{len(viols)},\"{' | '.join(v.policy_id for v in viols)}\""
            )
        out.write_text("\n".join(rows))
        print(f"CSV report saved → {out.resolve()}")
