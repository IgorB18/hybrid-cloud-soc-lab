"""Generate evidence records. Scoring is separate from detection."""
from collections import deque
import json
import pandas as pd
from .log_parser import parse_task


def bursts(group, threshold, minutes):
    """Start on a rolling threshold, extend until a gap exceeds the window."""
    window = pd.Timedelta(minutes=minutes)
    recent = deque()
    active = []
    for i, t in group["TimeGenerated"].items():
        if active and t - active[-1][1] > window:
            yield group.loc[[index for index, _ in active]]
            active = []
        if active:
            active.append((i, t))
            continue
        while recent and t - recent[0][1] > window:
            recent.popleft()
        recent.append((i, t))
        if len(recent) >= threshold:
            active = list(recent)
            recent.clear()
    if active:
        yield group.loc[[index for index, _ in active]]


def detect_logins(windows):
    findings = []
    auth = windows[windows.EventID.isin([4624, 4625, 4740])].sort_values("TimeGenerated")
    for (host, user), group in auth.groupby(["Computer", "TargetUserName"]):
        for series in bursts(group[group.EventID == 4625], 5, 5):
            start, end = series.TimeGenerated.iloc[[0, -1]]
            stop = end + pd.Timedelta(minutes=15)
            times = group.TimeGenerated
            locked = ((group.EventID == 4740) & times.between(start, stop)).any()
            success = ((group.EventID == 4624) & (times > end) & (times <= stop)).any()
            findings.append(dict(Time=start.isoformat(), Kind="Login burst", Host=host,
                                 User=user, Failures=len(series), Seconds=round((end-start).total_seconds(), 2),
                                 LockoutSeen=bool(locked), SuccessAfter=bool(success)))
    return findings


IAM = {"CreateUser", "CreateAccessKey", "AttachUserPolicy", "PutUserPolicy",
       "AddUserToGroup", "CreateLoginProfile", "DeleteUser"}


def field(value):
    return "Unknown" if pd.isna(value) else str(value)


def detect_iam_activity(aws):
    findings = []
    selected = aws[(aws.EventSource == "iam.amazonaws.com") & aws.EventName.isin(IAM)]
    for event in selected.itertuples():
        try:
            params = json.loads(event.RequestParameters)
        except (TypeError, ValueError):
            params = {}
        target = params.get("userName") if isinstance(params, dict) else None
        actor = event.SessionIssuerUserName
        if pd.isna(actor):
            actor = event.UserIdentityArn
        findings.append(dict(Time=event.TimeGenerated.isoformat(), Kind="IAM change",
                             Action=event.EventName, TargetUser=field(target), Actor=field(actor),
                             Outcome="No error recorded" if pd.isna(event.ErrorCode) else "Failed"))
    return findings


def detect_access_denied(aws):
    findings = []
    codes = ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation"]
    denied = aws[aws.ErrorCode.isin(codes)].sort_values("TimeGenerated")
    for (actor, ip), group in denied.groupby(["UserIdentityArn", "SourceIpAddress"], dropna=False):
        if pd.isna(actor) and pd.isna(ip):
            continue
        for series in bursts(group, 5, 10):
            findings.append(dict(Time=series.TimeGenerated.iloc[0].isoformat(),
                                 Kind="AWS denial burst", Actor=field(actor), SourceIP=field(ip),
                                 Attempts=len(series), Services=sorted(series.EventSource.dropna().unique())))
    return findings


def detect_scheduled_tasks(windows):
    findings = []
    for event in windows[windows.EventID == 4698].itertuples():
        task = parse_task(event.EventData)
        if not task:
            task = dict(Task="Unparsed", RunAs="Unknown", Commands=[])
        system = task["RunAs"].upper() in {"S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM"}
        findings.append(dict(Time=event.TimeGenerated.isoformat(), Kind="Task creation",
                             Host=field(event.Computer), SystemPrivileges=system, **task))
    return findings
