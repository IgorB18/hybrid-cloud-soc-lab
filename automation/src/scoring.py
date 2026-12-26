"""Lab priorities, not compromise probabilities."""
import re


def expected_task(task, commands):
    if len(commands) != 1:
        return False
    name, path = task.lower(), commands[0].lower()
    if name == r"\microsoft\windows\defrag\scheduleddefrag":
        return path in {r"%windir%\system32\defrag.exe", r"c:\windows\system32\defrag.exe"}
    if name == r"\microsoft\windows\windows defender\windows defender scheduled scan":
        return bool(re.fullmatch(
            r"c:\\programdata\\microsoft\\windows defender\\platform\\[0-9.-]+\\mpcmdrun\.exe", path))
    return False


def priority(event):
    kind = event["Kind"]
    if kind == "Login burst":
        if event["SuccessAfter"]:
            return 85, "Check the later successful login against the user's activity."
        if event["LockoutSeen"]:
            return 60, "Lockout observed. Verify its cause and the user's access."
        return 45, "Review repeated failures and the logon context."
    if kind == "AWS denial burst":
        return 45, "Check the requested services and expected role permissions."
    if kind == "IAM change":
        if event["Outcome"] == "Failed":
            return 25, "Request failed. Check the caller's intent."
        return 55, "Check authorisation and subsequent permissions or credentials."
    if kind != "Task creation":
        raise ValueError(f"Unsupported finding: {kind}")
    if not event["Commands"] or event["RunAs"] == "Unknown":
        return 45, "Incomplete task details. Inspect the original event."
    if event["SystemPrivileges"] and expected_task(event["Task"], event["Commands"]):
        return 10, "Matches a maintenance name and path. Arguments and file identity unverified."
    if event["SystemPrivileges"]:
        return 65, "Unrecognised SYSTEM task. Verify its creator, trigger and action."
    return 30, "Review task ownership and command."


def score(event):
    points, reason = priority(event)
    level = "High" if points >= 75 else "Medium" if points >= 40 else "Low"
    return {**event, "Score": points, "Priority": level, "Review": reason}
