"""
Realistic sample dataset covering every policy scenario.
"""
from datetime import datetime, timedelta
from src.models.user import (
    User, Role, Permission, UserStatus, EmployeeLifecycle, RiskLevel
)

now = datetime.now()


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------

PERM = {
    "read_reports":     Permission("read_reports",     "reports",     "read"),
    "write_reports":    Permission("write_reports",    "reports",     "write"),
    "read_users":       Permission("read_users",       "users",       "read"),
    "write_users":      Permission("write_users",      "users",       "write"),
    "delete_users":     Permission("delete_users",     "users",       "delete"),
    "approve_finance":  Permission("approve_finance",  "finance",     "admin",  is_privileged=True),
    "request_finance":  Permission("request_finance",  "finance",     "write"),
    "deploy_prod":      Permission("deploy_prod",      "production",  "execute", is_privileged=True),
    "system_admin":     Permission("system_admin",     "*",           "admin",  is_privileged=True),
    "audit_logs":       Permission("audit_logs",       "audit",       "read"),
    "payroll_write":    Permission("payroll_write",    "payroll",     "write",  is_privileged=True),
    "hr_write":         Permission("hr_write",         "hr",          "write",  is_privileged=True),
    "wildcard_all":     Permission("wildcard_all",     "*",           "*",      is_privileged=True),
}


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

ROLE = {
    "analyst": Role(
        "R01", "analyst", "Finance",
        permissions=[PERM["read_reports"], PERM["write_reports"]],
        risk_level=RiskLevel.LOW,
    ),
    "finance_approver": Role(
        "R02", "finance_approver", "Finance",
        permissions=[PERM["approve_finance"]],
        is_admin_role=False,
        risk_level=RiskLevel.HIGH,
    ),
    "finance_requester": Role(
        "R03", "finance_requester", "Finance",
        permissions=[PERM["request_finance"]],
        risk_level=RiskLevel.LOW,
    ),
    "sys_admin": Role(
        "R04", "system_admin", "IT",
        permissions=[PERM["system_admin"]],
        is_admin_role=True,
        risk_level=RiskLevel.CRITICAL,
    ),
    "auditor": Role(
        "R05", "auditor", "Compliance",
        permissions=[PERM["audit_logs"], PERM["read_reports"]],
        risk_level=RiskLevel.MEDIUM,
    ),
    "developer": Role(
        "R06", "developer", "Engineering",
        permissions=[PERM["read_reports"], PERM["write_reports"]],
        risk_level=RiskLevel.LOW,
    ),
    "prod_deployer": Role(
        "R07", "prod_deployer", "Engineering",
        permissions=[PERM["deploy_prod"]],
        is_admin_role=True,
        risk_level=RiskLevel.HIGH,
    ),
    "hr_admin": Role(
        "R08", "hr_admin", "HR",
        permissions=[PERM["hr_write"], PERM["write_users"]],
        is_admin_role=True,
        risk_level=RiskLevel.HIGH,
    ),
    "payroll_admin": Role(
        "R09", "payroll_admin", "HR",
        permissions=[PERM["payroll_write"]],
        is_admin_role=True,
        risk_level=RiskLevel.HIGH,
    ),
    "db_admin": Role(
        "R10", "db_admin", "IT",
        permissions=[PERM["system_admin"]],
        is_admin_role=True,
        risk_level=RiskLevel.CRITICAL,
    ),
}


# ---------------------------------------------------------------------------
# Users (each designed to trigger specific policies)
# ---------------------------------------------------------------------------

SAMPLE_USERS = [

    # --- CLEAN user (no violations expected) ---
    User(
        user_id="U001", username="alice.chen", email="alice@corp.com",
        department="Finance", job_title="Senior Analyst", manager_id="MGR01",
        status=UserStatus.ACTIVE,
        roles=[ROLE["analyst"]],
        join_date=now - timedelta(days=400),
        last_access_review=now - timedelta(days=30),
        mfa_enabled=True,
    ),

    # --- P001 / LMJ-L001: Terminated user still has roles ---
    User(
        user_id="U002", username="bob.smith", email="bob@corp.com",
        department="IT", job_title="Sys Admin", manager_id="MGR02",
        status=UserStatus.TERMINATED,
        roles=[ROLE["sys_admin"]],
        termination_date=now - timedelta(days=5),
        join_date=now - timedelta(days=730),
        last_access_review=now - timedelta(days=100),
        mfa_enabled=True,
    ),

    # --- P004: SoD violation — finance_approver + finance_requester ---
    User(
        user_id="U003", username="carol.jones", email="carol@corp.com",
        department="Finance", job_title="Finance Manager", manager_id="MGR03",
        status=UserStatus.ACTIVE,
        roles=[ROLE["finance_approver"], ROLE["finance_requester"]],
        join_date=now - timedelta(days=600),
        last_access_review=now - timedelta(days=60),
        mfa_enabled=True,
    ),

    # --- P006: Privileged user without MFA ---
    User(
        user_id="U004", username="dave.wilson", email="dave@corp.com",
        department="IT", job_title="System Administrator", manager_id="MGR02",
        status=UserStatus.ACTIVE,
        roles=[ROLE["sys_admin"]],
        join_date=now - timedelta(days=200),
        last_access_review=now - timedelta(days=45),
        mfa_enabled=False,   # <-- VIOLATION
    ),

    # --- P007: Stale access review (>90 days) ---
    User(
        user_id="U005", username="eve.martinez", email="eve@corp.com",
        department="Engineering", job_title="Lead Developer", manager_id="MGR04",
        status=UserStatus.ACTIVE,
        roles=[ROLE["developer"], ROLE["prod_deployer"]],
        join_date=now - timedelta(days=800),
        last_access_review=now - timedelta(days=120),  # <-- overdue
        mfa_enabled=True,
    ),

    # --- P009 / LMJ-J001: New joiner (<30 days) with admin role ---
    User(
        user_id="U006", username="frank.nguyen", email="frank@corp.com",
        department="IT", job_title="Junior Admin", manager_id="MGR02",
        status=UserStatus.ACTIVE,
        roles=[ROLE["sys_admin"]],        # <-- too powerful for a joiner
        join_date=now - timedelta(days=7),
        last_access_review=None,
        mfa_enabled=True,
    ),

    # --- P003 / LMJ-M001: Mover retaining old-department roles ---
    User(
        user_id="U007", username="grace.kim", email="grace@corp.com",
        department="Engineering",          # moved from Finance
        job_title="Software Engineer", manager_id="MGR04",
        status=UserStatus.ACTIVE,
        roles=[ROLE["developer"], ROLE["finance_approver"]],  # finance_approver is stale
        join_date=now - timedelta(days=500),
        last_role_change=now - timedelta(days=10),
        last_access_review=now - timedelta(days=50),
        mfa_enabled=True,
    ),

    # --- P005: Multiple admin roles ---
    User(
        user_id="U008", username="henry.patel", email="henry@corp.com",
        department="IT", job_title="Super Admin", manager_id="MGR02",
        status=UserStatus.ACTIVE,
        roles=[ROLE["sys_admin"], ROLE["db_admin"], ROLE["prod_deployer"]],
        join_date=now - timedelta(days=1000),
        last_access_review=now - timedelta(days=40),
        mfa_enabled=True,
    ),

    # --- P010: Wildcard permission ---
    User(
        user_id="U009", username="iris.taylor", email="iris@corp.com",
        department="IT", job_title="Platform Engineer", manager_id="MGR02",
        status=UserStatus.ACTIVE,
        roles=[ROLE["developer"]],
        extra_permissions=[PERM["wildcard_all"]],   # <-- CRITICAL
        join_date=now - timedelta(days=300),
        last_access_review=now - timedelta(days=20),
        mfa_enabled=True,
    ),

    # --- P004 (SoD): system_admin + auditor ---
    User(
        user_id="U010", username="james.brown", email="james@corp.com",
        department="Compliance", job_title="IT Auditor", manager_id="MGR05",
        status=UserStatus.ACTIVE,
        roles=[ROLE["sys_admin"], ROLE["auditor"]],
        join_date=now - timedelta(days=450),
        last_access_review=now - timedelta(days=85),
        mfa_enabled=True,
    ),

    # --- HR SoD: hr_admin + payroll_admin ---
    User(
        user_id="U011", username="karen.white", email="karen@corp.com",
        department="HR", job_title="HR Manager", manager_id="MGR06",
        status=UserStatus.ACTIVE,
        roles=[ROLE["hr_admin"], ROLE["payroll_admin"]],
        join_date=now - timedelta(days=700),
        last_access_review=now - timedelta(days=30),
        mfa_enabled=True,
    ),

    # --- P008: Dormant privileged account ---
    User(
        user_id="U012", username="leo.garcia", email="leo@corp.com",
        department="IT", job_title="Network Admin", manager_id="MGR02",
        status=UserStatus.INACTIVE,
        roles=[ROLE["sys_admin"]],
        join_date=now - timedelta(days=900),
        last_access_review=now - timedelta(days=60),
        mfa_enabled=True,
    ),

    # --- LMJ-L002: Leaver account still ACTIVE ---
    User(
        user_id="U013", username="mia.johnson", email="mia@corp.com",
        department="Finance", job_title="Analyst", manager_id="MGR03",
        status=UserStatus.ACTIVE,         # <-- should be TERMINATED/SUSPENDED
        termination_date=now - timedelta(days=3),
        roles=[ROLE["analyst"]],
        join_date=now - timedelta(days=365),
        last_access_review=now - timedelta(days=50),
        mfa_enabled=False,
    ),

    # --- Clean privileged user (all controls in place) ---
    User(
        user_id="U014", username="noah.clark", email="noah@corp.com",
        department="IT", job_title="Security Engineer", manager_id="MGR02",
        status=UserStatus.ACTIVE,
        roles=[ROLE["auditor"]],
        join_date=now - timedelta(days=600),
        last_access_review=now - timedelta(days=25),
        mfa_enabled=True,
    ),
]
