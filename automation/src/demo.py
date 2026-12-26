"""Synthetic fixtures only. No local exports or credentials are read."""
import json
from html import escape
import pandas as pd


def sample():
    start = pd.Timestamp("2026-01-01T11:59:46Z")
    windows, aws = [], []
    for day in (0, 2):
        t = start + pd.Timedelta(days=day)
        for i in range(10):
            windows.append((t + pd.Timedelta(seconds=i*2), 4625, "lab-user", None))
        windows.append((windows[-1][0], 4740, "lab-user", None))
    tasks = [
        (r"\Microsoft\Windows\Defrag\ScheduledDefrag", r"%windir%\system32\defrag.exe"),
        (r"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
         r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe"),
        (r"\Lab-Check", r"C:\Windows\System32\whoami.exe"),
        (r"\Lab-Check", r"C:\Windows\System32\whoami.exe")]
    for i, (uri, cmd) in enumerate(tasks):
        xml = (f'<Task xmlns="urn:example"><RegistrationInfo><URI>{uri}</URI></RegistrationInfo>'
               '<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals>'
               f'<Actions><Exec><Command>{cmd}</Command></Exec></Actions></Task>')
        windows.append((start + pd.Timedelta(hours=i+1), 4698, None, escape(xml)))
    for i in range(3):
        aws.append(dict(TimeGenerated=start + pd.Timedelta(hours=i), EventName="CreateUser",
                        EventSource="iam.amazonaws.com", RequestParameters=json.dumps({"userName": f"test-{i}"}),
                        ErrorCode=None, UserIdentityArn="demo-session", SessionIssuerUserName="demo-role",
                        SourceIpAddress="192.0.2.1", AwsEventId=f"demo-{i}"))
    df = pd.DataFrame(windows, columns=["TimeGenerated", "EventID", "TargetUserName", "EventData"])
    df["Computer"] = "example-host"
    return df, pd.DataFrame(aws)
