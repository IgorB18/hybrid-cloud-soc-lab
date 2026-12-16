# Hybrid Cloud SOC Lab

A hands-on security operations lab built to practise threat hunting, detection engineering and incident response across Windows and AWS using Microsoft Sentinel. All simulations were authorised and performed in my own lab environment.

## Architecture

```mermaid
flowchart LR
    W[Windows Server VM] --> A[Azure Monitor Agent]
    A --> L[Log Analytics workspace]
    C[AWS CloudTrail] --> S[Amazon S3]
    S -->|Object notifications| Q[Amazon SQS]
    Q --> D[Sentinel AWS connector]
    S -->|Log retrieval| D
    I[IAM role / OIDC federation] -.-> D
    D --> L
    L --> M[Microsoft Sentinel]
    M --> R[Analytics rules and incidents]
```

Windows security events were collected using Azure Monitor Agent, with process creation and command-line auditing enabled. AWS management events were collected through CloudTrail, S3 and SQS using a resource-scoped IAM role and federated OIDC authentication instead of permanent access keys.

## Detection engineering

| Detection | Telemetry | MITRE ATT&CK | Evidence |
|---|---|---|---|
| Repeated authentication failures | Windows 4625 | T1110.001 | [Query results](screenshots/windows/brute-force-detection.png) |
| Suspicious SYSTEM scheduled task | Windows 4698 | T1053.005 | [Task evidence](screenshots/windows/scheduled-task-evidence.png) |
| IAM user creation | AWS CloudTrail CreateUser | T1136.003 | [Generated incidents](screenshots/aws/iam-duplicate-incidents.png) |

Detection queries are available in [detections/](detections/). Each rule generated incidents during lab testing. These are educational detections, not production-ready rules.

## Windows investigation and response

- Established a security event baseline and enabled enhanced process telemetry.
- Correlated reconnaissance utilities in five-minute windows using KQL.
- Simulated ten failed local authentication attempts over 18 seconds. Investigated the account lifecycle, authentication timeline and process identifiers; no successful logon was observed in the investigated window.
- Disabled the test account and verified containment through Windows event 4725.
- Simulated scheduled task creation under SYSTEM using a benign executable. Extracted task metadata from encoded event XML and detected the activity. The one-time task demonstrated the technique rather than durable persistence.
- Closed Windows incidents as benign positive security testing.

[Reconnaissance correlation](screenshots/windows/correlated-reconnaissance.png) · [Authentication timeline](screenshots/windows/authentication-timeline.png) · [Containment verification](screenshots/windows/containment-verification.png) · [Scheduled task rule](screenshots/windows/scheduled-task-rule.png)

## AWS investigation and detection tuning

Integrated AWS CloudTrail and confirmed ingestion into the `AWSCloudTrail` table. Created unprivileged test IAM users without console access or access keys to simulate account creation. Both a custom analytics rule and an existing unusual IAM user creation detection generated incidents.

The initial custom rule ran every five minutes with a 30-minute lookback, producing six cases within approximately 20 minutes. I introduced ingestion-time filtering and extended the event-time lookback to accommodate delayed telemetry. Subsequent testing generated cases, but exactly-once detection was not established.

Observed ingestion latency across 761 events: average 6.66 minutes, minimum 1 minute, maximum 10 minutes (minute-resolution measurement). These are observed values, not delivery guarantees.

[CloudTrail ingestion](screenshots/aws/cloudtrail-ingestion.png) · [Latency query](threat-hunting/aws-ingestion-latency.kql)

## Limitations

Account creation and scheduled task activity can be legitimate. Production detections require contextual enrichment, approved provisioning baselines, robust deduplication and monitoring of ingestion delays. The ingestion-time filter may miss events if execution is delayed. This lab used controlled simulations, not real compromises. Python automation is outside the completed scope.
