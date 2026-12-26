# Synthetic SOC triage example

Windows rows: 26 | AWS rows: 3

**9 review items** · High 0 · Medium 7 · Low 2

Scores guide review. They do not confirm compromise. All times are UTC. False means no matching record was seen in the supplied data.

## 1. Task creation · Medium (65/100)

2026-01-01T14:59:46+00:00  
Unrecognised SYSTEM task. Verify its creator, trigger and action.

<pre>
Host: example-host
SystemPrivileges: True
Task: \Lab-Check
RunAs: S-1-5-18
Commands: [&#x27;C:\\Windows\\System32\\whoami.exe&#x27;]
</pre>

## 2. Task creation · Medium (65/100)

2026-01-01T15:59:46+00:00  
Unrecognised SYSTEM task. Verify its creator, trigger and action.

<pre>
Host: example-host
SystemPrivileges: True
Task: \Lab-Check
RunAs: S-1-5-18
Commands: [&#x27;C:\\Windows\\System32\\whoami.exe&#x27;]
</pre>

## 3. Login burst · Medium (60/100)

2026-01-01T11:59:46+00:00  
Lockout observed. Verify its cause and the user's access.

<pre>
Host: example-host
User: lab-user
Failures: 10
Seconds: 18.0
LockoutSeen: True
SuccessAfter: False
</pre>

## 4. Login burst · Medium (60/100)

2026-01-03T11:59:46+00:00  
Lockout observed. Verify its cause and the user's access.

<pre>
Host: example-host
User: lab-user
Failures: 10
Seconds: 18.0
LockoutSeen: True
SuccessAfter: False
</pre>

## 5. IAM change · Medium (55/100)

2026-01-01T11:59:46+00:00  
Check authorisation and subsequent permissions or credentials.

<pre>
Action: CreateUser
TargetUser: test-0
Actor: demo-role
Outcome: No error recorded
</pre>

## 6. IAM change · Medium (55/100)

2026-01-01T12:59:46+00:00  
Check authorisation and subsequent permissions or credentials.

<pre>
Action: CreateUser
TargetUser: test-1
Actor: demo-role
Outcome: No error recorded
</pre>

## 7. IAM change · Medium (55/100)

2026-01-01T13:59:46+00:00  
Check authorisation and subsequent permissions or credentials.

<pre>
Action: CreateUser
TargetUser: test-2
Actor: demo-role
Outcome: No error recorded
</pre>

## 8. Task creation · Low (10/100)

2026-01-01T12:59:46+00:00  
Matches a maintenance name and path. Arguments and file identity unverified.

<pre>
Host: example-host
SystemPrivileges: True
Task: \Microsoft\Windows\Defrag\ScheduledDefrag
RunAs: S-1-5-18
Commands: [&#x27;%windir%\\system32\\defrag.exe&#x27;]
</pre>

## 9. Task creation · Low (10/100)

2026-01-01T13:59:46+00:00  
Matches a maintenance name and path. Arguments and file identity unverified.

<pre>
Host: example-host
SystemPrivileges: True
Task: \Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan
RunAs: S-1-5-18
Commands: [&#x27;C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.4-0\\MpCmdRun.exe&#x27;]
</pre>
