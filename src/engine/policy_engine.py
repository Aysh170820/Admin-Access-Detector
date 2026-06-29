"""
Core policy evaluation engine.

Evaluates users against all registered policies and aggregates violations.
"""
from datetime import datetime, timedelta
from typing import Optional

from ..models.user import (
    User, UserStatus, EmployeeLifecycle, RiskLevel, Permission
)
from ..models.policy import (
    Policy, PolicyViolation, PolicySeverity, PolicyAction
)


# ---------------------------------------------------------------------------
# Built-in policy definitions
# ---------------------------------------------------------------------------

def _make_violation(policy: Policy, user: User, description: str, evidence: dict) -> PolicyViolation:
    return PolicyViolation(
        policy_id=policy.policy_id,
        policy_name=policy.name,
        user_id=user.user_id,
        username=user.username,
        description=description,
        severity=policy.severity,
        recommended_action=policy.action,
        evidence=evidence,
    )


def _policy_terminated_with_access(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P001",
        name="Terminated User Active Access",
        description="Terminated users must have all access revoked immediately.",
        severity=PolicySeverity.CRITICAL,
        action=PolicyAction.REVOKE,
        evaluate=lambda u: None,
        risk_level=RiskLevel.CRITICAL,
    )
    if user.status == UserStatus.TERMINATED and (user.roles or user.extra_permissions):
        return _make_violation(
            p, user,
            f"Terminated user '{user.username}' still holds {len(user.roles)} role(s) "
            f"and {len(user.extra_permissions)} extra permission(s).",
            {
                "roles": [r.name for r in user.roles],
                "extra_permissions": [perm.name for perm in user.extra_permissions],
                "termination_date": str(user.termination_date),
            },
        )
    return None


def _policy_leaver_active_roles(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P002",
        name="Leaver Retaining Privileged Roles",
        description="Users in leaver state must not retain admin or privileged roles.",
        severity=PolicySeverity.CRITICAL,
        action=PolicyAction.REVOKE,
        evaluate=lambda u: None,
        risk_level=RiskLevel.CRITICAL,
    )
    if user.lifecycle_state == EmployeeLifecycle.LEAVER:
        admin_roles = [r for r in user.roles if r.is_admin_role]
        if admin_roles:
            return _make_violation(
                p, user,
                f"Leaver '{user.username}' still holds admin role(s): "
                + ", ".join(r.name for r in admin_roles),
                {"admin_roles": [r.name for r in admin_roles]},
            )
    return None


def _policy_mover_old_roles_retained(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P003",
        name="Mover Retaining Old Department Roles",
        description="Users who changed department should not retain roles from the previous one.",
        severity=PolicySeverity.VIOLATION,
        action=PolicyAction.REQUIRE_REVIEW,
        evaluate=lambda u: None,
        risk_level=RiskLevel.HIGH,
    )
    if user.lifecycle_state == EmployeeLifecycle.MOVER and user.last_role_change:
        stale_roles = [
            r for r in user.roles
            if r.department not in ("", user.department)
        ]
        if stale_roles:
            return _make_violation(
                p, user,
                f"Mover '{user.username}' (now in {user.department}) retains roles "
                f"from other departments: " + ", ".join(r.department for r in stale_roles),
                {
                    "current_department": user.department,
                    "stale_roles": [{"role": r.name, "dept": r.department} for r in stale_roles],
                },
            )
    return None


def _policy_separation_of_duties(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P004",
        name="Separation of Duties (SoD) Violation",
        description="Certain role combinations create conflicts of interest.",
        severity=PolicySeverity.VIOLATION,
        action=PolicyAction.ALERT,
        evaluate=lambda u: None,
        risk_level=RiskLevel.HIGH,
    )
    conflicting_pairs = [
        ("finance_approver", "finance_requester"),
        ("system_admin", "auditor"),
        ("developer", "prod_deployer"),
        ("hr_admin", "payroll_admin"),
        ("data_owner", "data_auditor"),
    ]
    role_names = {r.name for r in user.roles}
    for role_a, role_b in conflicting_pairs:
        if role_a in role_names and role_b in role_names:
            return _make_violation(
                p, user,
                f"SoD conflict: '{user.username}' holds both '{role_a}' and '{role_b}'.",
                {"conflicting_roles": [role_a, role_b]},
            )
    return None


def _policy_excess_admin_privilege(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P005",
        name="Excessive Admin Privilege",
        description="Users should not hold more than one admin-level role unless explicitly approved.",
        severity=PolicySeverity.WARNING,
        action=PolicyAction.FLAG,
        evaluate=lambda u: None,
        risk_level=RiskLevel.HIGH,
    )
    admin_roles = [r for r in user.roles if r.is_admin_role]
    if len(admin_roles) > 1:
        return _make_violation(
            p, user,
            f"'{user.username}' holds {len(admin_roles)} admin roles: "
            + ", ".join(r.name for r in admin_roles),
            {"admin_roles": [r.name for r in admin_roles]},
        )
    return None


def _policy_privileged_no_mfa(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P006",
        name="Privileged User Without MFA",
        description="All users with privileged or admin access must have MFA enabled.",
        severity=PolicySeverity.CRITICAL,
        action=PolicyAction.SUSPEND,
        evaluate=lambda u: None,
        risk_level=RiskLevel.CRITICAL,
    )
    if user.is_privileged and not user.mfa_enabled and user.status == UserStatus.ACTIVE:
        return _make_violation(
            p, user,
            f"Privileged user '{user.username}' does not have MFA enabled.",
            {"is_privileged": True, "mfa_enabled": False},
        )
    return None


def _policy_stale_access_review(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P007",
        name="Stale Access Review",
        description="Access reviews must be conducted at least every 90 days for privileged users.",
        severity=PolicySeverity.WARNING,
        action=PolicyAction.REQUIRE_REVIEW,
        evaluate=lambda u: None,
        risk_level=RiskLevel.MEDIUM,
    )
    if user.is_privileged and user.status == UserStatus.ACTIVE:
        days = user.days_since_review
        if days is None or days > 90:
            return _make_violation(
                p, user,
                f"Privileged user '{user.username}' access review is overdue "
                f"({days if days else 'never reviewed'} days).",
                {"days_since_review": days, "threshold_days": 90},
            )
    return None


def _policy_dormant_account(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P008",
        name="Dormant Privileged Account",
        description="Privileged accounts inactive for >30 days should be reviewed.",
        severity=PolicySeverity.VIOLATION,
        action=PolicyAction.REQUIRE_REVIEW,
        evaluate=lambda u: None,
        risk_level=RiskLevel.HIGH,
    )
    if (
        user.status == UserStatus.INACTIVE
        and user.is_privileged
        and user.last_access_review
        and (datetime.now() - user.last_access_review).days > 30
    ):
        return _make_violation(
            p, user,
            f"Dormant privileged account '{user.username}' has been inactive for "
            f"{(datetime.now() - user.last_access_review).days} days.",
            {"inactive_days": (datetime.now() - user.last_access_review).days},
        )
    return None


def _policy_joiner_excessive_access(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P009",
        name="Joiner Over-Provisioned",
        description="New joiners (< 30 days) should not hold admin or critical roles.",
        severity=PolicySeverity.VIOLATION,
        action=PolicyAction.ALERT,
        evaluate=lambda u: None,
        risk_level=RiskLevel.HIGH,
    )
    if (
        user.lifecycle_state == EmployeeLifecycle.JOINER
        and user.join_date
        and (datetime.now() - user.join_date).days < 30
    ):
        critical_roles = [
            r for r in user.roles
            if r.is_admin_role or r.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        ]
        if critical_roles:
            return _make_violation(
                p, user,
                f"Joiner '{user.username}' ({(datetime.now() - user.join_date).days} days old) "
                f"has high-risk roles: " + ", ".join(r.name for r in critical_roles),
                {
                    "days_since_join": (datetime.now() - user.join_date).days,
                    "risky_roles": [r.name for r in critical_roles],
                },
            )
    return None


def _policy_wildcard_permission(user: User) -> Optional[PolicyViolation]:
    p = Policy(
        policy_id="P010",
        name="Wildcard / Super-Admin Permission",
        description="No user should hold a wildcard or unrestricted admin permission.",
        severity=PolicySeverity.CRITICAL,
        action=PolicyAction.REVOKE,
        evaluate=lambda u: None,
        risk_level=RiskLevel.CRITICAL,
    )
    wildcard_perms = [
        perm for perm in user.all_permissions
        if perm.action in ("*", "admin") or perm.resource in ("*", "all")
    ]
    if wildcard_perms:
        return _make_violation(
            p, user,
            f"User '{user.username}' holds wildcard/super-admin permissions.",
            {"wildcard_permissions": [p.name for p in wildcard_perms]},
        )
    return None


# Registry of all built-in policy evaluators
BUILT_IN_POLICIES = [
    _policy_terminated_with_access,
    _policy_leaver_active_roles,
    _policy_mover_old_roles_retained,
    _policy_separation_of_duties,
    _policy_excess_admin_privilege,
    _policy_privileged_no_mfa,
    _policy_stale_access_review,
    _policy_dormant_account,
    _policy_joiner_excessive_access,
    _policy_wildcard_permission,
]


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Evaluates all registered policies against a set of users."""

    def __init__(self, custom_policies: list = None):
        self._policies = list(BUILT_IN_POLICIES)
        if custom_policies:
            self._policies.extend(custom_policies)

    def add_policy(self, evaluator):
        self._policies.append(evaluator)

    def evaluate_user(self, user: User) -> list[PolicyViolation]:
        violations = []
        for evaluator in self._policies:
            try:
                result = evaluator(user)
                if result:
                    violations.append(result)
            except Exception as exc:
                print(f"[WARN] Policy evaluator {evaluator.__name__} raised: {exc}")
        return violations

    def evaluate_all(self, users: list[User]) -> dict[str, list[PolicyViolation]]:
        """Returns mapping of user_id -> violations list."""
        return {
            user.user_id: self.evaluate_user(user)
            for user in users
        }
