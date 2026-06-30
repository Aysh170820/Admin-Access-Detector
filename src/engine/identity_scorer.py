"""
Identity Score calculator for AWS IAM users.

Produces a 0–100 score (higher = more risk) and classifies privilege level.
"""
from ..models.iam_identity import IAMIdentity, PrivilegeLevel, AccessKeyStatus
from ..models.policy import PolicyViolation, PolicySeverity


SEVERITY_WEIGHTS = {
    PolicySeverity.CRITICAL:  40,
    PolicySeverity.VIOLATION: 25,
    PolicySeverity.WARNING:   10,
    PolicySeverity.INFO:       2,
}


def classify_privilege_level(identity: IAMIdentity) -> PrivilegeLevel:
    """Determine the effective privilege level from all attached policies."""
    if identity.is_admin:
        if any(p.policy_name == "AdministratorAccess" for p in identity.all_policies):
            return PrivilegeLevel.SUPER_ADMIN
        return PrivilegeLevel.ADMIN

    has_iam = any(p.allows_iam_actions for p in identity.all_policies)
    if has_iam:
        return PrivilegeLevel.ADMIN

    has_write = any(
        any(a.endswith(":*") or a in ("*",) for a in s.actions)
        for p in identity.all_policies
        for s in p.statements
        if s.effect == "Allow"
    )
    if has_write:
        return PrivilegeLevel.WRITE

    has_limited_write = any(
        any("Create" in a or "Put" in a or "Update" in a or "Delete" in a for a in s.actions)
        for p in identity.all_policies
        for s in p.statements
        if s.effect == "Allow"
    )
    if has_limited_write:
        return PrivilegeLevel.LIMITED_WRITE

    if identity.all_policies:
        return PrivilegeLevel.READ_ONLY

    return PrivilegeLevel.NONE


def compute_identity_score(identity: IAMIdentity, violations: list[PolicyViolation]) -> int:
    score = 0

    # Violations
    for v in violations:
        score += SEVERITY_WEIGHTS.get(v.severity, 5)

    # Privilege level base score
    privilege_scores = {
        PrivilegeLevel.SUPER_ADMIN:   20,
        PrivilegeLevel.ADMIN:         15,
        PrivilegeLevel.WRITE:          8,
        PrivilegeLevel.LIMITED_WRITE:  4,
        PrivilegeLevel.READ_ONLY:      2,
        PrivilegeLevel.NONE:           0,
    }
    score += privilege_scores.get(identity.privilege_level, 0)

    # No MFA on console
    if identity.console_access and not identity.mfa_enabled:
        score += 15

    # Active keys = programmatic exposure
    active_keys = identity.active_access_keys
    score += len(active_keys) * 5

    # Old keys
    for key in active_keys:
        if key.age_days and key.age_days > 90:
            score += 10

    # Unused keys (created but never called)
    for key in active_keys:
        if key.last_used_date is None:
            score += 8

    # Untracked (no tags)
    if not identity.tags:
        score += 5

    # Super admin + access key combo
    if identity.is_admin and active_keys:
        score += 15

    return min(score, 100)


def classify_risk_band(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"
