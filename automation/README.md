# Windows and AWS incident triage

Python analyses exported Microsoft Sentinel data and generates a prioritised investigation queue. The default run works offline. No external IP lookups or account changes are performed.

[Read the synthetic example report](reports/sample_report.md)

## Quick start

Use Python 3.10+ from this directory. The offline demo needs only pandas.

    python -m pip install "pandas>=2,<4"
    python main.py --demo
    python -m unittest discover -v

The demo generates 29 synthetic rows and nine review items. It never reads the private exports. Only demo mode writes reports/sample_report.md.

## Analyse local exports

Put windows_events.csv and aws_events.csv under data/ using the columns in queries/. Supply UTC timestamps. Run:

    python main.py

Review reports/triage.md or process reports/triage.json. Both private reports are regenerated on every offline run. Keep the originals, credentials and private reports outside Git. Check staged files before publishing. The ignore rules do not untrack previously committed files.

## Optional live collection

Install requirements.txt. Set AZURE_WORKSPACE_ID (Log Analytics workspace GUID) and AZURE_TENANT_ID in a private .env in this folder. Use a browser account with permission to query both tables.

    python -m pip install -r requirements.txt
    python main.py --collect

This requests 30 days of selected events using Azure Monitor, refuses existing CSV paths, and stops on partial or empty results. Retention and API limits apply. The export is a snapshot, not a continuous monitor.

## Review rules

- Five 4625 failures on one host and username in five rolling minutes start a burst. Gaps over five minutes separate bursts. Check for 4740 during the burst or within 15 minutes after, and 4624 within 15 minutes after the last failure. Base 45, lockout 60, subsequent success 85. Correlation does not establish who logged in. Domains, IPs and logon types are not matched.
- Five access denials per identity ARN and IP within ten minutes score 45. Longer bursts extend until a gap exceeds ten minutes. Missing keys can reduce attribution.
- Selected IAM requests score 55 when no error is recorded or 25 on failure. Confirm against CloudTrail and change records. AWS event IDs are deduplicated when present.
- Each 4698 registration stays visible. Unrecognised SYSTEM tasks score 65, two familiar Windows maintenance name/path pairs score 10, incomplete actions or principals score 45 and other tasks score 30. Only the first principal is examined. Creation does not prove execution. Verify arguments and binaries manually.

Scores are lab heuristics. High starts at 75, Medium at 40. All lower scores are Low. Findings can overlap and are not incident counts. Absent records may reflect limited coverage.

## Code map

- main.py coordinates collection, analysis and output.
- src/azure_client.py and queries/ retrieve events.
- src/log_parser.py normalises timestamps, removes duplicate AWS IDs and parses task XML.
- src/detections.py groups events and extracts evidence.
- src/scoring.py assigns priorities and suggested checks.
- src/reporting.py writes Markdown and JSON.
- src/demo.py and tests/ support reproducible offline validation.
