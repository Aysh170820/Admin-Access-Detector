"""
AWS IAM data fetcher.

Pulls real IAM users, their attached/inline/group policies,
access keys, MFA status, and last-used metadata from AWS.

Requires: boto3, valid AWS credentials (env vars, ~/.aws/credentials, or IAM role).
"""
import json
import logging
from datetime import datetime, timezone
from typing import Optional

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False

from ..models.iam_identity import (
    IAMIdentity, IAMPolicy, IAMPolicyStatement, AccessKey,
    AccessKeyStatus, PrivilegeLevel,
)

logger = logging.getLogger("iam_fetcher")


class IAMFetcher:
    """
    Fetches IAM identities from AWS with full policy detail.

    Usage:
        fetcher = IAMFetcher(profile_name="default", account_id="123456789012")
        identities = fetcher.fetch_all_users()
    """

    def __init__(
        self,
        profile_name: Optional[str] = None,
        region: str = "us-east-1",
        account_id: Optional[str] = None,
    ):
        if not BOTO3_AVAILABLE:
            raise ImportError("boto3 is required: pip install boto3")

        session = boto3.Session(profile_name=profile_name, region_name=region)
        self.iam = session.client("iam")
        self.sts = session.client("sts")
        self.region = region
        self._account_id = account_id

    @property
    def account_id(self) -> str:
        if not self._account_id:
            self._account_id = self.sts.get_caller_identity()["Account"]
        return self._account_id

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def fetch_all_users(self) -> list[IAMIdentity]:
        """Fetch all IAM users with complete privilege detail."""
        logger.info("Fetching IAM credential report...")
        self._ensure_credential_report()

        logger.info("Listing IAM users...")
        users = []
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for raw in page["Users"]:
                try:
                    identity = self._build_identity(raw)
                    users.append(identity)
                    logger.info("  Fetched: %s", identity.username)
                except Exception as exc:
                    logger.error("Failed to fetch user %s: %s", raw.get("UserName"), exc)
        logger.info("Total users fetched: %d", len(users))
        return users

    # ------------------------------------------------------------------
    # Identity builder
    # ------------------------------------------------------------------

    def _build_identity(self, raw_user: dict) -> IAMIdentity:
        username = raw_user["UserName"]
        user_id = raw_user["UserId"]
        arn = raw_user["Arn"]
        created = raw_user.get("CreateDate")
        password_last_used = raw_user.get("PasswordLastUsed")

        # Login profile (console access)
        console_access = self._has_console_access(username)

        # MFA
        mfa_devices = self.iam.list_mfa_devices(UserName=username)["MFADevices"]
        mfa_enabled = len(mfa_devices) > 0

        # Access keys
        access_keys = self._fetch_access_keys(username)

        # Attached policies (direct)
        attached_policies = self._fetch_attached_user_policies(username)

        # Inline policies
        inline_policies = self._fetch_inline_user_policies(username)

        # Groups + group policies
        groups, group_policies = self._fetch_group_policies(username)

        # Tags
        tags = {}
        try:
            tag_list = self.iam.list_user_tags(UserName=username)["Tags"]
            tags = {t["Key"]: t["Value"] for t in tag_list}
        except ClientError:
            pass

        identity = IAMIdentity(
            user_id=user_id,
            username=username,
            arn=arn,
            account_id=self.account_id,
            created_date=created,
            password_last_used=password_last_used,
            password_enabled=console_access,
            mfa_enabled=mfa_enabled,
            console_access=console_access,
            access_keys=access_keys,
            attached_policies=attached_policies,
            inline_policies=inline_policies,
            groups=groups,
            group_policies=group_policies,
            tags=tags,
        )
        return identity

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _ensure_credential_report(self):
        import time
        self.iam.generate_credential_report()
        for _ in range(10):
            resp = self.iam.get_credential_report()
            if resp.get("Content"):
                return
            time.sleep(2)

    def _has_console_access(self, username: str) -> bool:
        try:
            self.iam.get_login_profile(UserName=username)
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                return False
            raise

    def _fetch_access_keys(self, username: str) -> list[AccessKey]:
        keys = []
        resp = self.iam.list_access_keys(UserName=username)
        for k in resp["AccessKeyMetadata"]:
            key_id = k["AccessKeyId"]
            last_used_info = self.iam.get_access_key_last_used(AccessKeyId=key_id).get(
                "AccessKeyLastUsed", {}
            )
            keys.append(AccessKey(
                key_id=key_id,
                status=AccessKeyStatus(k["Status"]),
                created_date=k.get("CreateDate"),
                last_used_date=last_used_info.get("LastUsedDate"),
                last_used_service=last_used_info.get("ServiceName"),
                last_used_region=last_used_info.get("Region"),
            ))
        return keys

    def _fetch_attached_user_policies(self, username: str) -> list[IAMPolicy]:
        policies = []
        paginator = self.iam.get_paginator("list_attached_user_policies")
        for page in paginator.paginate(UserName=username):
            for p in page["AttachedPolicies"]:
                policy = self._fetch_policy_detail(p["PolicyArn"], p["PolicyName"])
                if policy:
                    policies.append(policy)
        return policies

    def _fetch_inline_user_policies(self, username: str) -> list[IAMPolicy]:
        policies = []
        paginator = self.iam.get_paginator("list_user_policies")
        for page in paginator.paginate(UserName=username):
            for policy_name in page["PolicyNames"]:
                doc = self.iam.get_user_policy(UserName=username, PolicyName=policy_name)[
                    "PolicyDocument"
                ]
                statements = self._parse_statements(doc)
                policies.append(IAMPolicy(
                    policy_name=policy_name,
                    policy_arn=None,
                    is_aws_managed=False,
                    is_customer_managed=False,
                    is_inline=True,
                    statements=statements,
                ))
        return policies

    def _fetch_group_policies(self, username: str) -> tuple[list[str], list[IAMPolicy]]:
        group_names = []
        policies = []
        resp = self.iam.list_groups_for_user(UserName=username)
        for g in resp["Groups"]:
            gname = g["GroupName"]
            group_names.append(gname)

            # Attached group policies
            pag = self.iam.get_paginator("list_attached_group_policies")
            for page in pag.paginate(GroupName=gname):
                for p in page["AttachedPolicies"]:
                    policy = self._fetch_policy_detail(p["PolicyArn"], p["PolicyName"])
                    if policy:
                        policies.append(policy)

            # Inline group policies
            pag2 = self.iam.get_paginator("list_group_policies")
            for page in pag2.paginate(GroupName=gname):
                for policy_name in page["PolicyNames"]:
                    doc = self.iam.get_group_policy(
                        GroupName=gname, PolicyName=policy_name
                    )["PolicyDocument"]
                    statements = self._parse_statements(doc)
                    policies.append(IAMPolicy(
                        policy_name=policy_name,
                        policy_arn=None,
                        is_aws_managed=False,
                        is_customer_managed=False,
                        is_inline=True,
                        statements=statements,
                        attached_to=[gname],
                    ))

        return group_names, policies

    def _fetch_policy_detail(self, arn: str, name: str) -> Optional[IAMPolicy]:
        try:
            meta = self.iam.get_policy(PolicyArn=arn)["Policy"]
            version_id = meta["DefaultVersionId"]
            doc = self.iam.get_policy_version(PolicyArn=arn, VersionId=version_id)[
                "PolicyVersion"
            ]["Document"]
            statements = self._parse_statements(doc)
            is_aws = arn.startswith("arn:aws:iam::aws:")
            return IAMPolicy(
                policy_name=name,
                policy_arn=arn,
                is_aws_managed=is_aws,
                is_customer_managed=not is_aws,
                is_inline=False,
                statements=statements,
            )
        except ClientError as exc:
            logger.warning("Could not fetch policy %s: %s", arn, exc)
            return None

    def _parse_statements(self, doc: dict) -> list[IAMPolicyStatement]:
        stmts = doc.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        result = []
        for s in stmts:
            actions = s.get("Action", [])
            resources = s.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            result.append(IAMPolicyStatement(
                effect=s.get("Effect", "Allow"),
                actions=actions,
                resources=resources,
                conditions=s.get("Condition", {}),
            ))
        return result
