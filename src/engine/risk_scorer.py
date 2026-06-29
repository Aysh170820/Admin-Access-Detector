"""
Risk scorer: computes a numeric risk score (0–100) for each user.
"""
from datetime import datetime

from ..models.user import User, UserStatus, EmployeeLifecycle, RiskLevel
from ..models.policy import PolicyViolation, PolicySeverity


SEVERITY_WEIGHTS = {
    PolicySeverity.INFO: 2,
    PolicySeverity.WARNING: 10,
    PolicySeverity.VIOLATION: 25,
    PolicySeverity.CRITICAL: 40,
}


def compute_risk_score(user: User, violations: list[PolicyViolation]) -> int:
    score = 0

    # Violations contribute the most
    for v in violations:
        score += SEVERITY_WEIGHTS.get(v.severity, 5)

    # Extra signals
    if user.is_privileged:
        score += 5

    if not user.mfa_enabled and user.is_privileged:
        score += 15

    if user.lifecycle_state in (EmployeeLifecycle.LEAVER, EmployeeLifecycle.MOVER):
        score += 10

    if user.days_since_review and user.days_since_review > 90:
        score += 10

    if user.status == UserStatus.TERMINATED and (user.roles or user.extra_permissions):
        score += 20

    # Multiple admin roles
    admin_count = sum(1 for r in user.roles if r.is_admin_role)
    score += max(0, (admin_count - 1) * 10)

    return min(score, 100)


def classify_risk(score: int) -> RiskLevel:
    if score >= 70:
        return RiskLevel.CRITICAL
    if score >= 45:
        return RiskLevel.HIGH
    if score >= 20:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
