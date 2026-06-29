from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional
from .user import User, RiskLevel


class PolicySeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    VIOLATION = "violation"
    CRITICAL = "critical"


class PolicyAction(Enum):
    ALERT = "alert"
    REVOKE = "revoke"
    SUSPEND = "suspend"
    REQUIRE_REVIEW = "require_review"
    FLAG = "flag"


@dataclass
class PolicyViolation:
    policy_id: str
    policy_name: str
    user_id: str
    username: str
    description: str
    severity: PolicySeverity
    recommended_action: PolicyAction
    evidence: dict = field(default_factory=dict)
    timestamp: Optional[str] = None

    def __post_init__(self):
        from datetime import datetime
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()


@dataclass
class Policy:
    policy_id: str
    name: str
    description: str
    severity: PolicySeverity
    action: PolicyAction
    # evaluate(user) -> PolicyViolation | None
    evaluate: Callable[[User], Optional[PolicyViolation]] = field(repr=False)
    enabled: bool = True
    risk_level: RiskLevel = RiskLevel.MEDIUM
