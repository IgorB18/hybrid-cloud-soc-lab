import argparse
from pathlib import Path
import pandas as pd
from src.detections import (
    detect_logins,
    detect_iam_activity,
    detect_access_denied
)
from src.log_parser import LogParser


BASE_DIR = Path(__file__).resolve().parent
QUERY_DIR = BASE_DIR / "queries"
DATA_DIR = BASE_DIR / "data"


def load_query(filename: str) -> str:
    return (QUERY_DIR / filename).read_text(encoding="utf-8")


def export_logs(azure, query_file: str, output_file: str):
    print(f"Retrieving {query_file}...")

    query = load_query(query_file)
    results = azure.run_query(query)

    if results.empty:
        print("No events found.")
        return

    output_path = DATA_DIR / output_file

    results.to_csv(output_path, index=False, mode="x")

    print(f"Saved {len(results):,} events to {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Automated SOC Incident Triage"
    )

    parser.add_argument(
        "--collect",
        action="store_true",
        help="Collect live logs from Azure Monitor"
    )

    args = parser.parse_args()

    DATA_DIR.mkdir(exist_ok=True)

    if args.collect:
        from src.azure_client import AzureClient

        azure = AzureClient()

        export_logs(azure, "windows.kql", "windows_events.csv")
        export_logs(azure, "aws.kql", "aws_events.csv")

    log_parser = LogParser(DATA_DIR)

    windows = log_parser.parse_windows()
    aws = log_parser.parse_aws()

    print("\n=== SOC AUTOMATION ===")

    print(f"\nWindows events: {len(windows):,}")
    print(f"AWS events: {len(aws):,}")
    print(f"Total events: {len(windows) + len(aws):,}")

    print("\n=== WINDOWS EVENT SUMMARY ===")
    print(windows["EventID"].value_counts())

    print("\n=== AWS EVENT SUMMARY ===")
    print(aws["EventName"].value_counts().head(15))

    print("\n=== AUTHENTICATION DETECTIONS ===")

    findings = detect_logins(windows)

    print(f"Suspicious login bursts: {len(findings)}")

    if findings:
        results = pd.DataFrame(findings)
        print(results.to_string(index=False))
    else:
        print("No suspicious authentication activity detected.")

    print("\n=== AWS IAM EVENT SUMMARY ===")

    iam_events = aws[
        aws["EventSource"] == "iam.amazonaws.com"
    ]

    print(iam_events["EventName"].value_counts().to_string())

    print("\n=== AWS FAILED API REQUESTS ===")

    failed_requests = aws[
        aws["ErrorCode"].notna()
    ]

    print(
        failed_requests["ErrorCode"]
        .value_counts()
        .to_string()
    )

    print("\n=== AWS IAM DETECTIONS ===")

    iam_findings = detect_iam_activity(aws)

    print(f"IAM detections: {len(iam_findings)}")

    if iam_findings:
        print(pd.DataFrame(iam_findings).to_string(index=False))

    print("\n=== AWS ACCESS DENIED DETECTIONS ===")

    denied_findings = detect_access_denied(aws)

    print(f"Access denied detections: {len(denied_findings)}")

    if denied_findings:
        print(pd.DataFrame(denied_findings).to_string(index=False))


if __name__ == "__main__":
    main()