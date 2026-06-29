"""
Admin Access Detector — entry point.

Run:
    python main.py
    python main.py --output json
    python main.py --output csv
    python main.py --output all
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from src.detector import AdminAccessDetector
from src.alerts.alert_manager import FileAlertChannel, ConsoleAlertChannel
from src.models.policy import PolicySeverity
from data.sample_data import SAMPLE_USERS


def main():
    parser = argparse.ArgumentParser(description="Admin Access Detector")
    parser.add_argument(
        "--output",
        choices=["console", "json", "csv", "all"],
        default="console",
        help="Report output format (default: console)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["info", "warning", "violation", "critical"],
        default="warning",
        help="Minimum severity to alert on (default: warning)",
    )
    args = parser.parse_args()

    severity_map = {
        "info": PolicySeverity.INFO,
        "warning": PolicySeverity.WARNING,
        "violation": PolicySeverity.VIOLATION,
        "critical": PolicySeverity.CRITICAL,
    }

    channels = [
        ConsoleAlertChannel(),
        FileAlertChannel("logs/alerts.jsonl"),
    ]

    detector = AdminAccessDetector(alert_channels=channels)
    detector.alert_manager.min_severity = severity_map[args.min_severity]

    print("\n  Starting Admin Access Detector scan...\n")
    report = detector.run(SAMPLE_USERS)

    if args.output == "console":
        report.print_summary()
    elif args.output == "json":
        report.print_summary()
        report.save_json("logs/audit_report.json")
    elif args.output == "csv":
        report.print_summary()
        report.save_csv("logs/audit_report.csv")
    elif args.output == "all":
        report.print_detailed()
        report.save_json("logs/audit_report.json")
        report.save_csv("logs/audit_report.csv")


if __name__ == "__main__":
    main()
