# AWS IAM Admin Access Detector

> Automatically audit every IAM user in your AWS account, score their risk from 0–100, detect privilege violations, and alert your security team — in seconds.

---

## What This Tool Does

Most AWS accounts accumulate IAM risk silently:
- Admins with no MFA enabled
- Access keys 200+ days old and never rotated
- Developers who can modify their own permissions
- Users who left the company but still have active access

This tool scans your entire IAM user base, runs **15 security checks** on every user, assigns each one an **Identity Score (0–100)**, and produces a color-coded report with recommended actions.

---

## Features

- **15 IAM Security Checks** — MFA, key rotation, privilege escalation, SoD violations, wildcard policies, dormant accounts, and more
- **Identity Score (0–100)** — every user gets a risk score so you know who to fix first
- **Privilege Level Classification** — `super_admin` / `admin` / `write` / `read_only` / `none`
- **Leaver / Mover / Joiner Detection** — lifecycle-aware checks for access that should have been revoked or updated
- **Mock Mode** — runs instantly with 15 simulated IAM users, no AWS credentials needed
- **Live AWS Mode** — connects to your real account via boto3
- **Color-coded terminal output** — red for CRITICAL, yellow for HIGH, green for LOW
- **JSON + CSV export** — machine-readable reports for SIEM tools or sharing with your team
- **Zero dependencies** — only needs Python 3.11+ and boto3

---

## The 15 Security Checks

| Check | What It Detects | Severity |
|-------|----------------|----------|
| IAM-001 | Admin user without MFA | 🔴 CRITICAL |
| IAM-002 | Access key not rotated in >90 days | 🟠 VIOLATION |
| IAM-003 | Active access key never used | 🟡 WARNING |
| IAM-004 | Two active access keys simultaneously | 🟡 WARNING |
| IAM-005 | Console access without MFA | 🔴 CRITICAL |
| IAM-006 | Custom policy grants `*:*` on `*` | 🔴 CRITICAL |
| IAM-007 | Policy allows privilege escalation (iam:PassRole, sts:AssumeRole) | 🔴 CRITICAL |
| IAM-008 | No console login for 90+ days | 🟠 VIOLATION |
| IAM-009 | Missing required tags (Department / Owner) | 🟡 WARNING |
| IAM-010 | IAM Full Access on non-dedicated admin (self-escalation risk) | 🔴 CRITICAL |
| IAM-011 | Active access key unused for 90+ days | 🟠 VIOLATION |
| IAM-012 | SoD: Developer with IAM management access | 🟠 VIOLATION |
| IAM-013 | Console account that has never logged in | 🟡 WARNING |
| IAM-014 | More than 5 policies attached (over-provisioned) | 🟡 WARNING |
| IAM-015 | AdministratorAccess + active access keys | 🔴 CRITICAL |

---

## Identity Score System

Every IAM user gets a score from **0 (safe) to 100 (maximum risk)**:

| Score | Risk Band | Color | Action |
|-------|-----------|-------|--------|
| 75 – 100 | CRITICAL | 🔴 Red | Fix immediately |
| 50 – 74 | HIGH | 🟠 Orange | Fix within 24–48 hours |
| 25 – 49 | MEDIUM | 🔵 Blue | Fix within 1 week |
| 0 – 24 | LOW | 🟢 Green | Monitor |

---

## Project Structure

```
admin-access-detector/
├── main.py                          # Entry point — CLI with --live / --output flags
├── src/
│   ├── aws/
│   │   ├── iam_fetcher.py           # Real AWS boto3 fetcher
│   │   ├── mock_fetcher.py          # 15 simulated IAM users for testing
│   │   └── iam_detector.py          # Top-level orchestrator
│   ├── engine/
│   │   ├── iam_policy_engine.py     # 15 IAM security checks
│   │   ├── identity_scorer.py       # 0-100 risk scoring
│   │   └── lmj_detector.py          # Leaver/Mover/Joiner lifecycle engine
│   ├── models/
│   │   ├── iam_identity.py          # IAMIdentity, IAMPolicy, AccessKey models
│   │   ├── user.py                  # Generic user/role/permission models
│   │   └── policy.py                # PolicyViolation, severity, action enums
│   ├── alerts/
│   │   └── alert_manager.py         # Console, File, Email, Webhook alert channels
│   └── reports/
│       └── iam_report.py            # Console, JSON, CSV report generator
└── data/
    └── sample_data.py               # Sample dataset for the generic detector
```

---

## Quick Start

### Run with mock data (no AWS needed)

```bash
# Clone the repo
git clone https://github.com/Aysh170820/admin-access-detector.git
cd admin-access-detector

# Run instantly — no AWS credentials needed
python3 main.py
```

### Run against your real AWS account

```bash
# Install the AWS SDK
pip3 install boto3

# Configure your AWS credentials
aws configure --profile iam-auditor

# Run the detector
python3 main.py --live --profile iam-auditor --region us-east-1
```

---

## All Command Options

```bash
# Mock mode (default)
python3 main.py                          # Full report + save JSON + CSV
python3 main.py --output summary         # Summary only
python3 main.py --output scores          # Identity score card only
python3 main.py --output violations      # Violations detail only

# Live AWS mode
python3 main.py --live                                        # Default profile
python3 main.py --live --profile iam-auditor                  # Named profile
python3 main.py --live --profile iam-auditor --region ap-south-1   # With region
python3 main.py --live --output all                           # Full report + export
```

---

## AWS Permissions Required

Attach this read-only policy to your audit user or role:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "iam:ListUsers", "iam:GetUser", "iam:ListUserTags",
      "iam:ListMFADevices", "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed",
      "iam:ListAttachedUserPolicies", "iam:ListUserPolicies", "iam:GetUserPolicy",
      "iam:ListGroupsForUser", "iam:ListAttachedGroupPolicies",
      "iam:ListGroupPolicies", "iam:GetGroupPolicy",
      "iam:GetPolicy", "iam:GetPolicyVersion", "iam:GetLoginProfile",
      "iam:GenerateCredentialReport", "iam:GetCredentialReport",
      "sts:GetCallerIdentity"
    ],
    "Resource": "*"
  }]
}
```

> This tool is **100% read-only**. It never modifies, deletes, or changes anything in your AWS account.

---

## Output Files

After running with `--output all`, two files are saved to `logs/`:

| File | Format | Use |
|------|--------|-----|
| `logs/iam_audit_report.json` | JSON | SIEM ingestion (Splunk, Datadog) |
| `logs/iam_audit_report.csv` | CSV | Share with management / compliance |

---

## Adding a Custom Policy Check

Any new check is just one Python function:

```python
def check_contractor_with_admin(identity):
    if "contractor" in identity.username.lower() and identity.is_admin:
        return PolicyViolation(
            policy_id="CUSTOM-001",
            policy_name="Contractor With Admin Access",
            user_id=identity.user_id,
            username=identity.username,
            description=f"Contractor '{identity.username}' has admin-level access.",
            severity=PolicySeverity.CRITICAL,
            recommended_action=PolicyAction.REVOKE,
        )

detector = AWSIAMDetector(extra_checks=[check_contractor_with_admin])
```

---

## Roadmap

- [x] AWS IAM user auditing with boto3
- [x] 15 security checks + identity scoring
- [x] Mock mode for testing without AWS
- [x] JSON + CSV export
- [ ] Azure AD / Entra ID integration
- [ ] AWS Lambda + EventBridge daily scheduler
- [ ] Slack / Teams webhook alerts
- [ ] Jira auto-ticket creation for CRITICAL findings
- [ ] Historical risk score trending per user

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.11+ |
| AWS SDK | boto3 |
| Policy Engine | Pure functions — stateless, independently testable |
| Alert Channels | Pluggable classes (Console, File, Email, Webhook) |
| External Dependencies | Zero (only boto3 for live mode) |

---

## Author

**Ayshwarya Mohan** — Cloud Security Automation

`#CloudSecurity` `#AWS` `#IAM` `#Python` `#DevSecOps` `#Automation`
