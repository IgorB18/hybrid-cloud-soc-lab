from collections import deque

import pandas as pd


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