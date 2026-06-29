from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class UserStatus(Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    TERMINATED = "terminated"
    ON_LEAVE = "on_leave"
    SUSPENDED = "suspended"


class EmployeeLifecycle(Enum):
    JOINER = "joiner"
    MOVER = "mover"      # role change / department transfer
    LEAVER = "leaver"
    STABLE = "stable"


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Permission:
    name: str
    resource: str
    action: str           # read | write | delete | admin | execute
    is_privileged: bool = False
    requires_approval: bool = False

    def __hash__(self):
        return hash((self.name, self.resource, self.action))

    def __eq__(self, other):
        return isinstance(other, Permission) and self.name == other.name


@dataclass
class Role:
    role_id: str
    name: str
    department: str
    permissions: list[Permission] = field(default_factory=list)
    is_admin_role: bool = False
    risk_level: RiskLevel = RiskLevel.LOW
    allowed_combinations: list[str] = field(default_factory=list)  # roles that can coexist


@dataclass
class User:
    user_id: str
    username: str
    email: str
    department: str
    job_title: str
    manager_id: Optional[str]
    status: UserStatus
    lifecycle_state: EmployeeLifecycle = EmployeeLifecycle.STABLE
    roles: list[Role] = field(default_factory=list)
    extra_permissions: list[Permission] = field(default_factory=list)
    join_date: Optional[datetime] = None
    last_role_change: Optional[datetime] = None
    termination_date: Optional[datetime] = None
    last_access_review: Optional[datetime] = None
    mfa_enabled: bool = False
    risk_score: int = 0

    @property
    def all_permissions(self) -> set[Permission]:
        perms = set(self.extra_permissions)
        for role in self.roles:
            perms.update(role.permissions)
        return perms

    @property
    def is_privileged(self) -> bool:
        return any(r.is_admin_role for r in self.roles) or any(
            p.is_privileged for p in self.extra_permissions
        )

    @property
    def days_since_review(self) -> Optional[int]:
        if not self.last_access_review:
            return None
        return (datetime.now() - self.last_access_review).days
