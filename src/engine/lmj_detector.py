"""
Leaver-Mover-Joiner lifecycle detector.

Infers the lifecycle state of each user from their profile and flags
access that should have been adjusted during the transition.
"""
from datetime import datetime, timedelta
from typing import Optional

from ..models.user import User, UserStatus, EmployeeLifecycle, RiskLevel
from ..models.policy import PolicyViolation, PolicySeverity, PolicyAction


class LMJDetector:
    """
    Detects lifecycle transitions and returns violations specific to each state.

    Rules:
    - JOINER  : join_date within last 30 days                          → provisioning check
    - LEAVER  : termination_date set OR status TERMINATED              → de-provisioning check
    - MOVER   : last_role_change within last 14 days + dept changed    → role-cleanup check
    - STABLE  : none of the above
    """

    JOINER_WINDOW_DAYS = 30
    MOVER_WINDOW_DAYS = 14

    def infer_lifecycle(self, user: User) -> EmployeeLifecycle:
        now = datetime.now()

        if user.status == UserStatus.TERMINATED or (
            user.termination_date and user.termination_date <= now
        ):
            return EmployeeLifecycle.LEAVER

        if user.join_date and (now - user.join_date).days <= self.JOINER_WINDOW_DAYS:
            return EmployeeLifecycle.JOINER

        if user.last_role_change and (now - user.last_role_change).days <= self.MOVER_WINDOW_DAYS:
            return EmployeeLifecycle.MOVER

        return EmployeeLifecycle.STABLE

    def sync_lifecycle_states(self, users: list[User]) -> list[User]:
        """Update each user's lifecycle_state in-place based on current data."""
        for user in users:
            user.lifecycle_state = self.infer_lifecycle(user)
        return users

    def get_lmj_violations(self, user: User) -> list[PolicyViolation]:
        violations = []
        state = user.lifecycle_state

        if state == EmployeeLifecycle.LEAVER:
            violations.extend(self._check_leaver(user))
        elif state == EmployeeLifecycle.MOVER:
            violations.extend(self._check_mover(user))
        elif state == EmployeeLifecycle.JOINER:
            violations.extend(self._check_joiner(user))

        return violations

    # ------------------------------------------------------------------
    # Leaver checks
    # ------------------------------------------------------------------
    def _check_leaver(self, user: User) -> list[PolicyViolation]:
        results = []

        if user.roles or user.extra_permissions:
            results.append(PolicyViolation(
                policy_id="LMJ-L001",
                policy_name="Leaver: Active Access Not Revoked",
                user_id=user.user_id,
                username=user.username,
                description=(
                    f"Leaver/terminated user '{user.username}' still has "
                    f"{len(user.roles)} role(s) and {len(user.extra_permissions)} permission(s) active."
                ),
                severity=PolicySeverity.CRITICAL,
                recommended_action=PolicyAction.REVOKE,
                evidence={
                    "roles": [r.name for r in user.roles],
                    "extra_permissions": [p.name for p in user.extra_permissions],
                    "termination_date": str(user.termination_date),
                },
            ))

        if user.status == UserStatus.ACTIVE:
            results.append(PolicyViolation(
                policy_id="LMJ-L002",
                policy_name="Leaver: Account Still Active",
                user_id=user.user_id,
                username=user.username,
                description=f"Terminated user '{user.username}' account status is still ACTIVE.",
                severity=PolicySeverity.CRITICAL,
                recommended_action=PolicyAction.SUSPEND,
                evidence={"account_status": user.status.value},
            ))

        return results

    # ------------------------------------------------------------------
    # Mover checks
    # ------------------------------------------------------------------
    def _check_mover(self, user: User) -> list[PolicyViolation]:
        results = []
        stale_roles = [r for r in user.roles if r.department not in ("", user.department)]

        if stale_roles:
            results.append(PolicyViolation(
                policy_id="LMJ-M001",
                policy_name="Mover: Stale Roles From Previous Department",
                user_id=user.user_id,
                username=user.username,
                description=(
                    f"'{user.username}' moved to '{user.department}' but retains "
                    f"roles from other department(s): "
                    + ", ".join({r.department for r in stale_roles})
                ),
                severity=PolicySeverity.VIOLATION,
                recommended_action=PolicyAction.REQUIRE_REVIEW,
                evidence={
                    "current_department": user.department,
                    "stale_roles": [{"name": r.name, "dept": r.department} for r in stale_roles],
                },
            ))

        privileged_stale = [r for r in stale_roles if r.is_admin_role]
        if privileged_stale:
            results.append(PolicyViolation(
                policy_id="LMJ-M002",
                policy_name="Mover: Privileged Stale Roles",
                user_id=user.user_id,
                username=user.username,
                description=(
                    f"'{user.username}' retains PRIVILEGED roles from prior department: "
                    + ", ".join(r.name for r in privileged_stale)
                ),
                severity=PolicySeverity.CRITICAL,
                recommended_action=PolicyAction.REVOKE,
                evidence={"privileged_stale_roles": [r.name for r in privileged_stale]},
            ))

        return results

    # ------------------------------------------------------------------
    # Joiner checks
    # ------------------------------------------------------------------
    def _check_joiner(self, user: User) -> list[PolicyViolation]:
        results = []
        days_old = (datetime.now() - user.join_date).days if user.join_date else 0

        high_risk_roles = [
            r for r in user.roles
            if r.is_admin_role or r.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        ]
        if high_risk_roles:
            results.append(PolicyViolation(
                policy_id="LMJ-J001",
                policy_name="Joiner: High-Risk Role Assigned Too Early",
                user_id=user.user_id,
                username=user.username,
                description=(
                    f"New joiner '{user.username}' ({days_old} days old) already has "
                    f"high-risk roles: " + ", ".join(r.name for r in high_risk_roles)
                ),
                severity=PolicySeverity.VIOLATION,
                recommended_action=PolicyAction.REQUIRE_REVIEW,
                evidence={
                    "days_since_join": days_old,
                    "high_risk_roles": [r.name for r in high_risk_roles],
                },
            ))

        if not user.mfa_enabled and user.roles:
            results.append(PolicyViolation(
                policy_id="LMJ-J002",
                policy_name="Joiner: MFA Not Yet Enabled",
                user_id=user.user_id,
                username=user.username,
                description=f"New joiner '{user.username}' has roles but MFA is not enabled.",
                severity=PolicySeverity.WARNING,
                recommended_action=PolicyAction.ALERT,
                evidence={"mfa_enabled": False, "days_since_join": days_old},
            ))

        return results
