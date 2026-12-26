from collections import deque

import pandas as pd

import json

def detect_logins(windows: pd.DataFrame) -> list[dict]:
    events = windows[
        windows["EventID"].isin([4624, 4625, 4740])
    ]

    events = events.sort_values("TimeGenerated")

    window = pd.Timedelta(minutes=5)
    follow = pd.Timedelta(minutes=15)

    findings = []

    for (host, user), group in events.groupby(
        ["Computer", "TargetUserName"]
    ):
        failures = group.loc[
            group["EventID"] == 4625,
            "TimeGenerated"
        ]

        recent = deque()
        bursts = []

        for t in failures:
            while recent and t - recent[0] > window:
                recent.popleft()

            recent.append(t)

            if bursts and t - bursts[-1][-1] <= window:
                bursts[-1].append(t)

            elif len(recent) >= 5:
                bursts.append(list(recent))

        times = group["TimeGenerated"]
        ids = group["EventID"]

        for burst in bursts:
            start, end = burst[0], burst[-1]
            stop = end + follow

            lockout = (
                (ids == 4740)
                & times.between(start, stop)
            ).any()

            success = (
                (ids == 4624)
                & (times > end)
                & (times <= stop)
            ).any()

            findings.append({
                "Host": host,
                "User": user,
                "Start": start,
                "Failures": len(burst),
                "Seconds": (end - start).total_seconds(),
                "LockoutSeen": bool(lockout),
                "SuccessAfter": bool(success)
            })

    return findings

def detect_iam_activity(aws: pd.DataFrame) -> list[dict]:

    monitored_events = {
        "CreateUser": "IAM User Creation",
        "CreateAccessKey": "Access Key Creation",
        "AttachUserPolicy": "User Policy Attachment",
        "PutUserPolicy": "Inline Policy Modification",
        "AddUserToGroup": "IAM Group Membership Change",
        "CreateLoginProfile": "Console Access Creation",
        "DeleteUser": "IAM User Deletion"
    }

    events = aws[
        (aws["EventSource"] == "iam.amazonaws.com")
        & (aws["EventName"].isin(monitored_events))
    ]

    findings = []

    for _, row in events.iterrows():

        try:
            params = json.loads(row["RequestParameters"])

            if not isinstance(params, dict):
                params = {}

        except (TypeError, json.JSONDecodeError):
            params = {}

        actor = row["SessionIssuerUserName"]

        if pd.isna(actor):
            actor = row["UserIdentityArn"]

        findings.append({
            "Time": row["TimeGenerated"],
            "Detection": monitored_events[row["EventName"]],
            "Actor": actor,
            "TargetUser": params.get("userName", "Unknown"),
            "SourceIP": row["SourceIpAddress"],
            "Region": row["AWSRegion"],
            "Outcome": (
                "Success"
                if pd.isna(row["ErrorCode"])
                else "Failure"
            )
        })

    return findings

def detect_access_denied(
    aws: pd.DataFrame,
    threshold: int = 5
) -> list[dict]:

    denied = aws[
        aws["ErrorCode"].isin([
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation"
        ])
    ].sort_values("TimeGenerated")

    findings = []
    window = pd.Timedelta(minutes=10)

    for (actor, ip), group in denied.groupby(
        ["UserIdentityArn", "SourceIpAddress"],
        dropna=False
    ):

        if pd.isna(actor) and pd.isna(ip):
            continue

        recent = deque()

        for _, row in group.iterrows():

            current_time = row["TimeGenerated"]

            while (
                recent
                and current_time - recent[0]["TimeGenerated"] > window
            ):
                recent.popleft()

            recent.append(row)

            if len(recent) >= threshold:

                findings.append({
                    "Detection": "Repeated AWS Access Denied",
                    "Actor": actor,
                    "SourceIP": ip,
                    "Attempts": len(recent),
                    "FirstAttempt": recent[0]["TimeGenerated"],
                    "LastAttempt": current_time,
                    "Services": sorted({
                        event["EventSource"]
                        for event in recent
                        if pd.notna(event["EventSource"])
                    })
                })

                recent.clear()

    return findings