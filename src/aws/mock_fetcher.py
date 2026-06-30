"""
Mock IAM fetcher for local testing without real AWS credentials.

Simulates a realistic AWS account with 15 IAM users covering
every detection scenario.
"""
from datetime import datetime, timezone, timedelta
from ..models.iam_identity import (
    IAMIdentity, IAMPolicy, IAMPolicyStatement, AccessKey,
    AccessKeyStatus, PrivilegeLevel,
)

now = datetime.now(timezone.utc)


def _days_ago(n):
    return now - timedelta(days=n)


# ---------------------------------------------------------------------------
# Policy builders
# ---------------------------------------------------------------------------

def _policy(name, arn=None, actions=("*",), resources=("*",),
            effect="Allow", aws_managed=False, inline=False):
    stmt = IAMPolicyStatement(effect=effect, actions=list(actions), resources=list(resources))
    return IAMPolicy(
        policy_name=name,
        policy_arn=arn or f"arn:aws:iam::aws:policy/{name}",
        is_aws_managed=aws_managed,
        is_customer_managed=not aws_managed and not inline,
        is_inline=inline,
        statements=[stmt],
    )


ADMIN_POLICY = _policy(
    "AdministratorAccess",
    "arn:aws:iam::aws:policy/AdministratorAccess",
    actions=["*"], resources=["*"], aws_managed=True,
)

READONLY_POLICY = _policy(
    "ReadOnlyAccess",
    "arn:aws:iam::aws:policy/ReadOnlyAccess",
    actions=["*:Describe*", "*:List*", "*:Get*"],
    resources=["*"], aws_managed=True,
)

S3_FULL = _policy(
    "AmazonS3FullAccess",
    "arn:aws:iam::aws:policy/AmazonS3FullAccess",
    actions=["s3:*"], resources=["*"], aws_managed=True,
)

EC2_FULL = _policy(
    "AmazonEC2FullAccess",
    "arn:aws:iam::aws:policy/AmazonEC2FullAccess",
    actions=["ec2:*"], resources=["*"], aws_managed=True,
)

IAM_FULL = _policy(
    "IAMFullAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
    actions=["iam:*"], resources=["*"], aws_managed=True,
)

POWER_USER = _policy(
    "PowerUserAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
    actions=["*"], resources=["*"], aws_managed=True,
)

BILLING_POLICY = _policy(
    "Billing",
    "arn:aws:iam::aws:policy/job-function/Billing",
    actions=["aws-portal:*", "budgets:*"],
    resources=["*"], aws_managed=True,
)

ESCALATION_INLINE = _policy(
    "DevOpsInlinePolicy",
    inline=True,
    actions=["iam:AttachUserPolicy", "iam:PutUserPolicy", "sts:AssumeRole"],
    resources=["*"],
)

CUSTOM_WILDCARD = _policy(
    "CustomWildcardPolicy",
    actions=["*"], resources=["*"],
)

# ---------------------------------------------------------------------------
# Mock IAM Users
# ---------------------------------------------------------------------------

MOCK_USERS: list[IAMIdentity] = [

    # U01 — Clean admin with all controls
    IAMIdentity(
        user_id="AIDA001", username="alice.admin", arn="arn:aws:iam::123456789012:user/alice.admin",
        account_id="123456789012", created_date=_days_ago(400),
        password_last_used=_days_ago(2), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[AccessKey("AKIA001A", AccessKeyStatus.ACTIVE, _days_ago(60), _days_ago(1), "s3", "us-east-1")],
        attached_policies=[ADMIN_POLICY],
        tags={"Department": "IT", "Owner": "alice.admin", "Environment": "production"},
    ),

    # U02 — Admin WITHOUT MFA (critical)
    IAMIdentity(
        user_id="AIDA002", username="bob.devops", arn="arn:aws:iam::123456789012:user/bob.devops",
        account_id="123456789012", created_date=_days_ago(200),
        password_last_used=_days_ago(5), password_enabled=True,
        mfa_enabled=False,   # VIOLATION
        console_access=True,
        access_keys=[AccessKey("AKIA002A", AccessKeyStatus.ACTIVE, _days_ago(90), _days_ago(3), "ec2", "us-west-2")],
        attached_policies=[ADMIN_POLICY],
        tags={"Department": "Engineering", "Owner": "bob.devops"},
    ),

    # U03 — Access key never rotated (>90 days old)
    IAMIdentity(
        user_id="AIDA003", username="carol.developer", arn="arn:aws:iam::123456789012:user/carol.developer",
        account_id="123456789012", created_date=_days_ago(500),
        password_last_used=_days_ago(10), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[AccessKey("AKIA003A", AccessKeyStatus.ACTIVE, _days_ago(180), _days_ago(2), "s3", "eu-west-1")],  # VIOLATION
        attached_policies=[S3_FULL, EC2_FULL],
        tags={"Department": "Engineering"},
    ),

    # U04 — Inactive user (90+ days no login) still has active keys
    IAMIdentity(
        user_id="AIDA004", username="dave.inactive", arn="arn:aws:iam::123456789012:user/dave.inactive",
        account_id="123456789012", created_date=_days_ago(600),
        password_last_used=_days_ago(120),   # VIOLATION
        password_enabled=True, mfa_enabled=True, console_access=True,
        access_keys=[AccessKey("AKIA004A", AccessKeyStatus.ACTIVE, _days_ago(200), _days_ago(100), "iam", "us-east-1")],
        attached_policies=[S3_FULL, IAM_FULL],
        tags={"Department": "Finance"},
    ),

    # U05 — Privilege escalation policy attached
    IAMIdentity(
        user_id="AIDA005", username="eve.escalation", arn="arn:aws:iam::123456789012:user/eve.escalation",
        account_id="123456789012", created_date=_days_ago(300),
        password_last_used=_days_ago(1), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[],
        attached_policies=[EC2_FULL],
        inline_policies=[ESCALATION_INLINE],    # VIOLATION
        tags={"Department": "DevOps"},
    ),

    # U06 — Two active access keys (should have max 1)
    IAMIdentity(
        user_id="AIDA006", username="frank.twokeys", arn="arn:aws:iam::123456789012:user/frank.twokeys",
        account_id="123456789012", created_date=_days_ago(250),
        password_last_used=_days_ago(7), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[
            AccessKey("AKIA006A", AccessKeyStatus.ACTIVE, _days_ago(45), _days_ago(1), "s3", "us-east-1"),
            AccessKey("AKIA006B", AccessKeyStatus.ACTIVE, _days_ago(30), _days_ago(2), "ec2", "us-east-1"),  # VIOLATION
        ],
        attached_policies=[S3_FULL],
        tags={"Department": "Engineering"},
    ),

    # U07 — No tags (untracked identity)
    IAMIdentity(
        user_id="AIDA007", username="ghost.user", arn="arn:aws:iam::123456789012:user/ghost.user",
        account_id="123456789012", created_date=_days_ago(150),
        password_last_used=_days_ago(15), password_enabled=False,
        mfa_enabled=False, console_access=False,
        access_keys=[AccessKey("AKIA007A", AccessKeyStatus.ACTIVE, _days_ago(150), _days_ago(5), "s3", "us-east-1")],
        attached_policies=[S3_FULL, EC2_FULL, IAM_FULL],
        tags={},   # VIOLATION — untagged
    ),

    # U08 — PowerUser + Billing (excessive combined privilege)
    IAMIdentity(
        user_id="AIDA008", username="henry.powerful", arn="arn:aws:iam::123456789012:user/henry.powerful",
        account_id="123456789012", created_date=_days_ago(700),
        password_last_used=_days_ago(3), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[AccessKey("AKIA008A", AccessKeyStatus.ACTIVE, _days_ago(20), _days_ago(1), "s3", "us-east-1")],
        attached_policies=[POWER_USER, BILLING_POLICY, IAM_FULL],
        tags={"Department": "Finance"},
    ),

    # U09 — Custom wildcard policy (non-AWS managed *)
    IAMIdentity(
        user_id="AIDA009", username="iris.wildcard", arn="arn:aws:iam::123456789012:user/iris.wildcard",
        account_id="123456789012", created_date=_days_ago(100),
        password_last_used=_days_ago(8), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[],
        attached_policies=[CUSTOM_WILDCARD],   # VIOLATION
        tags={"Department": "IT"},
    ),

    # U10 — Access key active but never used
    IAMIdentity(
        user_id="AIDA010", username="james.neverused", arn="arn:aws:iam::123456789012:user/james.neverused",
        account_id="123456789012", created_date=_days_ago(80),
        password_last_used=None, password_enabled=False,
        mfa_enabled=False, console_access=False,
        access_keys=[AccessKey("AKIA010A", AccessKeyStatus.ACTIVE, _days_ago(80), None, None, None)],  # VIOLATION
        attached_policies=[S3_FULL],
        tags={"Department": "Operations"},
    ),

    # U11 — Console access but no MFA and IAM permissions
    IAMIdentity(
        user_id="AIDA011", username="karen.nomfa", arn="arn:aws:iam::123456789012:user/karen.nomfa",
        account_id="123456789012", created_date=_days_ago(350),
        password_last_used=_days_ago(4), password_enabled=True,
        mfa_enabled=False, console_access=True,   # VIOLATION
        access_keys=[],
        attached_policies=[IAM_FULL],
        tags={"Department": "HR"},
    ),

    # U12 — Root-equivalent: AdministratorAccess + no MFA
    IAMIdentity(
        user_id="AIDA012", username="leo.superadmin", arn="arn:aws:iam::123456789012:user/leo.superadmin",
        account_id="123456789012", created_date=_days_ago(900),
        password_last_used=_days_ago(1), password_enabled=True,
        mfa_enabled=False, console_access=True,   # CRITICAL
        access_keys=[
            AccessKey("AKIA012A", AccessKeyStatus.ACTIVE, _days_ago(365), _days_ago(1), "iam", "us-east-1"),  # CRITICAL
        ],
        attached_policies=[ADMIN_POLICY, IAM_FULL],
        tags={"Department": "IT"},
    ),

    # U13 — Old inactive key + new active key (rotation in progress)
    IAMIdentity(
        user_id="AIDA013", username="mia.rotating", arn="arn:aws:iam::123456789012:user/mia.rotating",
        account_id="123456789012", created_date=_days_ago(400),
        password_last_used=_days_ago(2), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[
            AccessKey("AKIA013A", AccessKeyStatus.INACTIVE, _days_ago(200), _days_ago(15), "s3", "us-east-1"),
            AccessKey("AKIA013B", AccessKeyStatus.ACTIVE, _days_ago(5), _days_ago(1), "s3", "us-east-1"),
        ],
        attached_policies=[S3_FULL],
        tags={"Department": "Engineering"},
    ),

    # U14 — Clean read-only service account
    IAMIdentity(
        user_id="AIDA014", username="svc.monitoring", arn="arn:aws:iam::123456789012:user/svc.monitoring",
        account_id="123456789012", created_date=_days_ago(500),
        password_last_used=None, password_enabled=False,
        mfa_enabled=False, console_access=False,
        access_keys=[AccessKey("AKIA014A", AccessKeyStatus.ACTIVE, _days_ago(30), _days_ago(1), "cloudwatch", "us-east-1")],
        attached_policies=[READONLY_POLICY],
        tags={"Department": "Ops", "Type": "ServiceAccount"},
    ),

    # U15 — Developer with direct IAM full access (SoD violation)
    IAMIdentity(
        user_id="AIDA015", username="noah.developer", arn="arn:aws:iam::123456789012:user/noah.developer",
        account_id="123456789012", created_date=_days_ago(200),
        password_last_used=_days_ago(1), password_enabled=True,
        mfa_enabled=True, console_access=True,
        access_keys=[AccessKey("AKIA015A", AccessKeyStatus.ACTIVE, _days_ago(50), _days_ago(1), "s3", "ap-south-1")],
        attached_policies=[EC2_FULL, S3_FULL, IAM_FULL],  # IAM+Developer = SoD
        tags={"Department": "Engineering", "Role": "Developer"},
    ),
]
