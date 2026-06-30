"""
AWS IAM Access Detector — entry point.

Run with mock data (no AWS credentials needed):
    python3 main.py

Run against real AWS account:
    python3 main.py --live
    python3 main.py --live --profile my-aws-profile --region us-east-1

Output options:
    python3 main.py --output scores      # identity score card only
    python3 main.py --output violations  # violations only
    python3 main.py --output all         # full report + save JSON + CSV
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from src.aws.iam_detector import AWSIAMDetector


def main():
    parser = argparse.ArgumentParser(description="AWS IAM Access Detector")
    parser.add_argument("--live", action="store_true",
                        help="Connect to real AWS (requires boto3 + credentials)")
    parser.add_argument("--profile", default=None, help="AWS profile name")
    parser.add_argument("--region", default="us-east-1", help="AWS region")
    parser.add_argument(
        "--output",
        choices=["summary", "scores", "violations", "all"],
        default="all",
        help="Report output type (default: all)",
    )
    args = parser.parse_args()

    print("\n  AWS IAM Access Detector")
    print("  " + "=" * 40)

    if args.live:
        print("  Mode: LIVE  (connecting to AWS...)\n")
        try:
            from src.aws.iam_fetcher import IAMFetcher
            fetcher = IAMFetcher(profile_name=args.profile, region=args.region)
            identities = fetcher.fetch_all_users()
        except ImportError:
            print("  ERROR: boto3 not installed. Run: pip install boto3")
            sys.exit(1)
        except Exception as exc:
            print(f"  ERROR fetching from AWS: {exc}")
            sys.exit(1)
    else:
        print("  Mode: MOCK  (using simulated IAM data — run with --live for real AWS)\n")
        from src.aws.mock_fetcher import MOCK_USERS
        identities = MOCK_USERS

    detector = AWSIAMDetector()
    report = detector.run(identities)

    if args.output == "summary":
        report.print_summary()
    elif args.output == "scores":
        report.print_summary()
        report.print_identity_scores()
    elif args.output == "violations":
        report.print_summary()
        report.print_violations()
    elif args.output == "all":
        report.print_full()
        report.save_json("logs/iam_audit_report.json")
        report.save_csv("logs/iam_audit_report.csv")


if __name__ == "__main__":
    main()
