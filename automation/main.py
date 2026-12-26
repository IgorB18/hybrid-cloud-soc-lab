import argparse
from pathlib import Path
from src.log_parser import LogParser
from src.detections import (detect_logins, detect_scheduled_tasks,
                            detect_iam_activity, detect_access_denied)
from src.scoring import score
from src.reporting import save

BASE = Path(__file__).resolve().parent


def analyse(windows, aws):
    events = (detect_logins(windows) + detect_scheduled_tasks(windows)
              + detect_iam_activity(aws) + detect_access_denied(aws))
    return sorted(map(score, events), key=lambda f: (-f["Score"], f["Time"]))


def main():
    parser = argparse.ArgumentParser(description="Offline SOC triage by default")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Use synthetic events only")
    mode.add_argument("--collect", action="store_true", help="Fetch 30 days into an empty data folder")
    args = parser.parse_args()
    if args.demo:
        from src.demo import sample
        windows, aws = sample()
    else:
        if args.collect:
            from src.azure_client import collect
            collect(BASE)
        logs = LogParser(BASE / "data")
        windows, aws = logs.parse_windows(), logs.parse_aws()
    counts = {"Windows": len(windows), "AWS": len(aws)}
    findings = analyse(windows, aws)
    report = save(BASE / "reports", counts, findings, args.demo)
    print(f"Windows: {len(windows):,} | AWS: {len(aws):,} | Review items: {len(findings)}")
    for item in findings:
        print(f"{item['Score']:3}  {item['Priority']:6}  {item['Kind']:17} {item['Time']}")
    print(f"Report: {report}")


if __name__ == "__main__":
    main()
