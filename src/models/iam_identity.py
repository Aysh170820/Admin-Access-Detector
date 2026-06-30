"""
AWS IAM-specific identity models.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class IdentityType(Enum):
    IAM_USER = "iam_user"
    IAM_ROLE = "iam_role"
    IAM_GROUP = "iam_group"


class AccessKeyStatus(Enum):
    ACTIVE = "Active"
    INACTIVE = "Inactive"


class PrivilegeLevel(Enum):
    NONE = "none"
    READ_ONLY = "read_only"
    LIMITED_WRITE = "limited_write"
    WRITE = "write"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"      # AdministratorAccess or *:*


@dataclass
class AccessKey:
    key_id: str
    status: AccessKeyStatus
    created_date: Optional[datetime] = None
    last_used_date: Optional[datetime] = None
    last_used_service: Optional[str] = None
    last_used_region: Optional[str] = None

    @property
    def age_days(self) -> Optional[int]:
        if not self.created_date:
            return None
        return (datetime.now(self.created_date.tzinfo) - self.created_date).days

    @property
    def days_since_last_used(self) -> Optional[int]:
        if not self.last_used_date:
            return None
        return (datetime.now(self.last_used_date.tzinfo) - self.last_used_date).days


@dataclass
class IAMPolicyStatement:
    effect: str          # Allow | Deny
    actions: list[str]   # e.g. ["s3:*", "ec2:Describe*"]
    resources: list[str] # e.g. ["*", "arn:aws:s3:::my-bucket"]
    conditions: dict = field(default_factory=dict)

    @property
    def is_wildcard_action(self) -> bool:
        return any(a in ("*", "*:*") for a in self.actions)

    @property
    def is_wildcard_resource(self) -> bool:
        return "*" in self.resources

    @property
    def is_full_admin(self) -> bool:
        return self.is_wildcard_action and self.is_wildcard_resource and self.effect == "Allow"


@dataclass
class IAMPolicy:
    policy_name: str
    policy_arn: Optional[str]
    is_aws_managed: bool
    is_customer_managed: bool
    is_inline: bool
    statements: list[IAMPolicyStatement] = field(default_factory=list)
    attached_to: list[str] = field(default_factory=list)

    @property
    def is_admin_policy(self) -> bool:
        return self.policy_name in (
            "AdministratorAccess",
            "PowerUserAccess",
        ) or any(s.is_full_admin for s in self.statements)

    @property
    def has_wildcard_actions(self) -> bool:
        return any(s.is_wildcard_action and s.effect == "Allow" for s in self.statements)

    @property
    def has_wildcard_resources(self) -> bool:
        return any(s.is_wildcard_resource and s.effect == "Allow" for s in self.statements)

    @property
    def allows_iam_actions(self) -> bool:
        for s in self.statements:
            if s.effect == "Allow":
                if any(a.startswith("iam:") or a in ("*", "*:*") for a in s.actions):
                    return True
        return False

    @property
    def allows_privilege_escalation(self) -> bool:
        escalation_actions = {
            "iam:CreateUser", "iam:AttachUserPolicy", "iam:PutUserPolicy",
            "iam:AddUserToGroup", "iam:CreateAccessKey", "iam:UpdateLoginProfile",
            "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:PassRole",
            "sts:AssumeRole",
        }
        for s in self.statements:
            if s.effect == "Allow":
                for action in s.actions:
                    if action in escalation_actions or action in ("*", "*:*", "iam:*"):
                        return True
        return False


@dataclass
class IAMIdentity:
    """Unified model for IAM Users."""
    user_id: str
    username: str
    arn: str
    account_id: str
    created_date: Optional[datetime]
    password_last_used: Optional[datetime]
    password_enabled: bool
    mfa_enabled: bool
    console_access: bool
    access_keys: list[AccessKey] = field(default_factory=list)
    attached_policies: list[IAMPolicy] = field(default_factory=list)
    inline_policies: list[IAMPolicy] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    group_policies: list[IAMPolicy] = field(default_factory=list)
    tags: dict = field(default_factory=dict)

    # Computed after fetch
    privilege_level: PrivilegeLevel = PrivilegeLevel.NONE
    identity_score: int = 0

    @property
    def all_policies(self) -> list[IAMPolicy]:
        return self.attached_policies + self.inline_policies + self.group_policies

    @property
    def is_admin(self) -> bool:
        return any(p.is_admin_policy for p in self.all_policies)

    @property
    def active_access_keys(self) -> list[AccessKey]:
        return [k for k in self.access_keys if k.status == AccessKeyStatus.ACTIVE]

    @property
    def days_since_console_login(self) -> Optional[int]:
        if not self.password_last_used:
            return None
        return (datetime.now(self.password_last_used.tzinfo) - self.password_last_used).days

    @property
    def account_age_days(self) -> Optional[int]:
        if not self.created_date:
            return None
        return (datetime.now(self.created_date.tzinfo) - self.created_date).days

    @property
    def department(self) -> str:
        return self.tags.get("Department", self.tags.get("department", "Unknown"))

    @property
    def owner(self) -> str:
        return self.tags.get("Owner", self.tags.get("owner", "Unknown"))
