"""
AWSIAMDetector — top-level orchestrator for AWS IAM access auditing.
"""
from ..engine.iam_policy_engine import IAMPolicyEngine
from ..engine.identity_scorer import classify_privilege_level, compute_identity_score, classify_risk_band
from ..models.iam_identity import IAMIdentity
from ..models.policy import PolicyViolation
from ..reports.iam_report import IAMAuditReport


class AWSIAMDetector:
    """
    Orchestrates: fetch → classify privilege → evaluate policies → score → report.

    Usage with real AWS:
        from src.aws.iam_fetcher import IAMFetcher
        fetcher = IAMFetcher(profile_name="default")
        detector = AWSIAMDetector()
        report = detector.run(fetcher.fetch_all_users())

    Usage with mock data:
        from src.aws.mock_fetcher import MOCK_USERS
        detector = AWSIAMDetector()
        report = detector.run(MOCK_USERS)
    """

    def __init__(self, extra_checks: list = None):
        self.engine = IAMPolicyEngine(extra_checks)

    def run(self, identities: list[IAMIdentity]) -> IAMAuditReport:
        # 1. Classify privilege level for each identity
        for identity in identities:
            identity.privilege_level = classify_privilege_level(identity)

        # 2. Evaluate all policy checks
        violation_map: dict[str, list[PolicyViolation]] = self.engine.evaluate_all(identities)

        # 3. Compute identity score
        score_map: dict[str, tuple[int, str]] = {}
        for identity in identities:
            violations = violation_map.get(identity.user_id, [])
            score = compute_identity_score(identity, violations)
            band = classify_risk_band(score)
            identity.identity_score = score
            score_map[identity.user_id] = (score, band)

        return IAMAuditReport(
            identities=identities,
            violation_map=violation_map,
            score_map=score_map,
        )
