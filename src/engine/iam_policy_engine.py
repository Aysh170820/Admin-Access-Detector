"""
AWS IAM Policy Engine — 15 built-in IAM-specific checks.
"""
from datetime import datetime, timezone
from typing import Optional

from ..models.iam_identity import IAMIdentity, AccessKeyStatus, PrivilegeLevel
from ..models.policy import PolicyViolation, PolicySeverity, PolicyAction


# ---------------------------------------------------------------------------
# Violation factory
# ---------------------------------------------------------------------------

def _v(policy_id, policy_name, identity: IAMIdentity,
       description, severity, action, evidence=None) -> PolicyViolation:
    return PolicyViolation(
        policy_id=policy_id,
        policy_name=policy_name,
        user_id=identity.user_id,
        username=identity.username,
        description=description,
        severity=severity,
        recommended_action=action,
        evidence=evidence or {},
    )


# ---------------------------------------------------------------------------
# IAM Policy checks
# ---------------------------------------------------------------------------

def check_admin_no_mfa(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-001: Admin/privileged user without MFA."""
    if identity.is_admin and not identity.mfa_enabled and identity.console_access:
        return _v(
            "IAM-001", "Admin User Without MFA", identity,
            f"'{identity.username}' has AdministratorAccess but MFA is not enabled.",
            PolicySeverity.CRITICAL, PolicyAction.SUSPEND,
            {"admin": True, "mfa_enabled": False, "console_access": True},
        )


def check_stale_access_key(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-002: Active access key not rotated in >90 days."""
    for key in identity.active_access_keys:
        if key.age_days and key.age_days > 90:
            return _v(
                "IAM-002", "Stale Access Key (>90 days)", identity,
                f"Access key '{key.key_id}' is {key.age_days} days old without rotation.",
                PolicySeverity.VIOLATION, PolicyAction.REQUIRE_REVIEW,
                {"key_id": key.key_id, "age_days": key.age_days, "threshold": 90},
            )


def check_unused_access_key(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-003: Active access key that has never been used."""
    for key in identity.active_access_keys:
        if key.last_used_date is None and key.age_days and key.age_days > 30:
            return _v(
                "IAM-003", "Unused Active Access Key", identity,
                f"Access key '{key.key_id}' has been active for {key.age_days} days but never used.",
                PolicySeverity.WARNING, PolicyAction.REVOKE,
                {"key_id": key.key_id, "age_days": key.age_days, "last_used": None},
            )


def check_multiple_active_keys(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-004: User has more than one active access key."""
    active = identity.active_access_keys
    if len(active) > 1:
        return _v(
            "IAM-004", "Multiple Active Access Keys", identity,
            f"'{identity.username}' has {len(active)} active access keys (max recommended: 1).",
            PolicySeverity.WARNING, PolicyAction.FLAG,
            {"active_key_count": len(active), "key_ids": [k.key_id for k in active]},
        )


def check_console_no_mfa(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-005: Console access enabled but no MFA."""
    if identity.console_access and not identity.mfa_enabled:
        return _v(
            "IAM-005", "Console Access Without MFA", identity,
            f"'{identity.username}' has console login but MFA is disabled.",
            PolicySeverity.CRITICAL, PolicyAction.SUSPEND,
            {"console_access": True, "mfa_enabled": False},
        )


def check_wildcard_customer_policy(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-006: Customer-managed or inline policy grants *:* on *."""
    for policy in identity.all_policies:
        if not policy.is_aws_managed and policy.is_admin_policy:
            return _v(
                "IAM-006", "Custom Wildcard Policy (*:* on *)", identity,
                f"Customer/inline policy '{policy.policy_name}' grants full admin (*:* on *).",
                PolicySeverity.CRITICAL, PolicyAction.REVOKE,
                {"policy": policy.policy_name, "inline": policy.is_inline},
            )


def check_privilege_escalation(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-007: Policy allows privilege escalation actions."""
    for policy in identity.all_policies:
        if policy.allows_privilege_escalation:
            return _v(
                "IAM-007", "Privilege Escalation Risk", identity,
                f"Policy '{policy.policy_name}' contains privilege escalation actions "
                f"(iam:AttachUserPolicy, iam:PassRole, sts:AssumeRole, etc.).",
                PolicySeverity.CRITICAL, PolicyAction.REQUIRE_REVIEW,
                {"policy": policy.policy_name, "inline": policy.is_inline},
            )


def check_inactive_console_user(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-008: Console user has not logged in for >90 days."""
    if identity.console_access and identity.days_since_console_login:
        if identity.days_since_console_login > 90:
            return _v(
                "IAM-008", "Inactive Console User (>90 days)", identity,
                f"'{identity.username}' has not logged in for {identity.days_since_console_login} days.",
                PolicySeverity.VIOLATION, PolicyAction.REQUIRE_REVIEW,
                {"days_since_login": identity.days_since_console_login, "threshold": 90},
            )


def check_untagged_identity(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-009: IAM user has no tags (untracked / orphaned account)."""
    required_tags = {"Department", "Owner"}
    missing = required_tags - set(identity.tags.keys())
    if missing:
        return _v(
            "IAM-009", "Missing Required Tags", identity,
            f"'{identity.username}' is missing required tags: {', '.join(missing)}.",
            PolicySeverity.WARNING, PolicyAction.FLAG,
            {"missing_tags": list(missing), "existing_tags": identity.tags},
        )


def check_iam_full_access_non_admin(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-010: Non-admin user has IAMFullAccess (can self-escalate)."""
    has_iam_full = any(p.policy_name == "IAMFullAccess" or p.allows_iam_actions
                       for p in identity.all_policies)
    is_pure_admin = identity.is_admin and len(identity.all_policies) == 1
    if has_iam_full and not is_pure_admin:
        return _v(
            "IAM-010", "IAM Full Access on Non-Admin User", identity,
            f"'{identity.username}' has IAM write access but is not a dedicated admin — "
            f"can self-escalate privileges.",
            PolicySeverity.CRITICAL, PolicyAction.REVOKE,
            {"policies": [p.policy_name for p in identity.all_policies]},
        )


def check_access_key_long_unused(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-011: Active access key not used in >90 days."""
    for key in identity.active_access_keys:
        if key.days_since_last_used and key.days_since_last_used > 90:
            return _v(
                "IAM-011", "Access Key Unused for >90 Days", identity,
                f"Active key '{key.key_id}' has not been used for {key.days_since_last_used} days.",
                PolicySeverity.VIOLATION, PolicyAction.REVOKE,
                {"key_id": key.key_id, "days_since_used": key.days_since_last_used},
            )


def check_developer_with_iam(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-012: SoD — developer/engineer role also has IAM management access."""
    dept = identity.tags.get("Department", "")
    role_tag = identity.tags.get("Role", "")
    is_dev = "Engineer" in identity.tags.get("Role", "") or dept == "Engineering"
    has_iam = any(p.allows_iam_actions for p in identity.all_policies)
    if is_dev and has_iam:
        return _v(
            "IAM-012", "SoD: Developer With IAM Access", identity,
            f"'{identity.username}' (Engineering) has IAM management permissions — "
            f"can modify their own privileges.",
            PolicySeverity.VIOLATION, PolicyAction.ALERT,
            {"department": dept, "role": role_tag},
        )


def check_no_password_policy_console(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-013: User has console access but password has never been used (zombie account)."""
    if (
        identity.console_access
        and identity.password_last_used is None
        and identity.account_age_days
        and identity.account_age_days > 30
    ):
        return _v(
            "IAM-013", "Console Account Never Logged In", identity,
            f"'{identity.username}' has had console access for {identity.account_age_days} days "
            f"but has never logged in.",
            PolicySeverity.WARNING, PolicyAction.REQUIRE_REVIEW,
            {"account_age_days": identity.account_age_days, "password_last_used": None},
        )


def check_excessive_attached_policies(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-014: User has more than 5 policies attached (over-provisioned)."""
    total = len(identity.all_policies)
    if total > 5:
        return _v(
            "IAM-014", "Excessive Policies Attached", identity,
            f"'{identity.username}' has {total} policies attached — likely over-provisioned.",
            PolicySeverity.WARNING, PolicyAction.REQUIRE_REVIEW,
            {"total_policies": total, "policies": [p.policy_name for p in identity.all_policies]},
        )


def check_super_admin_with_access_key(identity: IAMIdentity) -> Optional[PolicyViolation]:
    """IAM-015: AdministratorAccess user also has active programmatic access keys."""
    if identity.is_admin and identity.active_access_keys:
        return _v(
            "IAM-015", "Super-Admin With Active Access Keys", identity,
            f"'{identity.username}' has AdministratorAccess AND active access keys — "
            f"programmatic full-admin access is extremely high risk.",
            PolicySeverity.CRITICAL, PolicyAction.REVOKE,
            {
                "admin_policies": [p.policy_name for p in identity.all_policies if p.is_admin_policy],
                "active_keys": [k.key_id for k in identity.active_access_keys],
            },
        )


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

IAM_POLICY_CHECKS = [
    check_admin_no_mfa,
    check_stale_access_key,
    check_unused_access_key,
    check_multiple_active_keys,
    check_console_no_mfa,
    check_wildcard_customer_policy,
    check_privilege_escalation,
    check_inactive_console_user,
    check_untagged_identity,
    check_iam_full_access_non_admin,
    check_access_key_long_unused,
    check_developer_with_iam,
    check_no_password_policy_console,
    check_excessive_attached_policies,
    check_super_admin_with_access_key,
]


class IAMPolicyEngine:
    def __init__(self, extra_checks: list = None):
        self._checks = list(IAM_POLICY_CHECKS)
        if extra_checks:
            self._checks.extend(extra_checks)

    def evaluate(self, identity: IAMIdentity) -> list[PolicyViolation]:
        violations = []
        seen_ids = set()
        for check in self._checks:
            try:
                result = check(identity)
                if result and result.policy_id not in seen_ids:
                    violations.append(result)
                    seen_ids.add(result.policy_id)
            except Exception as exc:
                print(f"[WARN] Check {check.__name__} failed: {exc}")
        return violations

    def evaluate_all(self, identities: list[IAMIdentity]) -> dict[str, list[PolicyViolation]]:
        return {i.user_id: self.evaluate(i) for i in identities}
