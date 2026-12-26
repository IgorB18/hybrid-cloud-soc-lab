# Hybrid Cloud SOC Lab

I built a security operations lab to investigate Windows and AWS activity in Microsoft Sentinel. I wrote KQL detection rules, tested them in my own environment and built a Python tool to automate the first stage of incident triage.

[Python automation](automation/) · [Sample triage report](automation/reports/sample_report.md) · [KQL detections](detections/) · [Screenshots](screenshots/)

## Lab results

The Python pipeline analysed **18,577 events** from the lab, including 2,651 Windows security events and 15,926 AWS CloudTrail events after processing.

| Investigation | What I found |
|---|---|
| Failed logins | Two bursts of 10 failures in about 18 seconds each. Both coincided with an account lockout. No successful logon for the same account and host appeared in the 15 minutes after either burst. |
| Scheduled tasks | All four tasks were configured to run as SYSTEM. Two matched Windows maintenance tasks and two were registrations of my test task. The account alone could not distinguish them. |
| AWS identity changes | Three successful IAM user creation requests matched the three lab accounts. |
| AWS access denials | None of the 13 access denials met the threshold of five in ten minutes for the same identity and source IP. |

## Architecture

```mermaid
flowchart TD
    A[AWS CloudTrail] -->|Logs| B[Amazon S3]
    B -->|SQS notifications| C[Microsoft Sentinel]
    D[Windows Server VM] -->|Azure Monitor Agent| C
    C -->|Azure Monitor Logs API| E[Python triage]
    E --> F[Markdown and JSON reports]
```

I enabled process creation and command-line auditing on the Azure VM. The AWS connector uses SQS notifications to find new CloudTrail logs in S3 and authenticates through an IAM role with OIDC. No permanent AWS access keys are required.

## Python automation

The [triage tool](automation/README.md) can collect logs from Azure Monitor or analyse saved CSV exports offline. It normalises timestamps, removes duplicate CloudTrail event IDs and groups related events into review items. Each item includes a priority, the supporting evidence and a suggested next check.

One login burst started at 11:59:46 and ended at 12:00:04. Fixed five-minute buckets would split those ten failures across noon. The Python detector uses a rolling window to keep them together, then checks for lockouts and subsequent successful logins.

### Try the demo

Run these commands from the repository root with Python 3.10+ in a virtual environment. The demo uses synthetic events and requires no cloud credentials.

```sh
cd automation
python -m pip install "pandas>=2,<4"
python main.py --demo
python -m unittest discover -v
```

The demo produces [nine review items](automation/reports/sample_report.md) from 29 synthetic events. The nine unit tests cover detection thresholds, correlation, XML parsing and priority scoring. The full lab exports and their reports stay local.

## Sentinel detection engineering

| Detection | Telemetry | MITRE ATT&CK | Evidence |
|---|---|---|---|
| Repeated authentication failures | Windows 4625 | T1110.001 | [Query results](screenshots/windows/brute-force-detection.png) |
| Suspicious SYSTEM scheduled task | Windows 4698 | T1053.005 | [Task evidence](screenshots/windows/scheduled-task-evidence.png) |
| IAM user creation | AWS CloudTrail CreateUser | T1136.003 | [Generated incidents](screenshots/aws/iam-duplicate-incidents.png) |

Each [KQL rule](detections/) generated incidents during authorised lab testing. The Python tool analyses the underlying events separately.

## Windows investigation and response

- Established a baseline and correlated reconnaissance utilities in five-minute windows using KQL.
- Reconstructed the test account's authentication timeline using account events and process identifiers. Disabled the account and verified the action through Windows event 4725.
- Registered a one-time SYSTEM task that called `whoami.exe`. Extracted the task name, executable and user ID from encoded XML in event 4698. This exercise demonstrated task creation without establishing durable persistence.
- Closed the Windows incidents as benign positives from authorised testing.

[Reconnaissance correlation](screenshots/windows/correlated-reconnaissance.png) · [Authentication timeline](screenshots/windows/authentication-timeline.png) · [Containment verification](screenshots/windows/containment-verification.png) · [Scheduled task rule](screenshots/windows/scheduled-task-rule.png)

## AWS investigation and detection tuning

I confirmed ingestion into the `AWSCloudTrail` table and created unprivileged IAM users without console access or access keys. Both my custom rule and an existing unusual IAM user creation detection generated incidents.

My custom rule initially checked the previous 30 minutes every five minutes. It generated six cases in about 20 minutes for the same activity. I measured ingestion delays across 761 CloudTrail events and found an average of **6.66 minutes**, with a range of 1–10 minutes at minute resolution.

I extended the event-time lookback to accommodate late arrivals and added an ingestion-time filter to reduce repeat alerts. Subsequent tests still generated incidents. I did not verify that every event generated exactly one incident.

[CloudTrail ingestion](screenshots/aws/cloudtrail-ingestion.png) · [Latency query](threat-hunting/aws-ingestion-latency.kql)

## Limitations

The scoring rules reflect this lab's baseline. A familiar task name and path cannot establish that an executable is trustworthy. A delayed rule run can miss events outside the ingestion-time filter. A missing success event only tells us what was visible in the available logs.

## Additional evidence

The [screenshots directory](screenshots/) contains the infrastructure configuration, threat hunts, detection rules and incident response evidence.
