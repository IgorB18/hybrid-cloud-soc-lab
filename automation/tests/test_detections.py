import unittest
import pandas as pd
from src.demo import sample
from src.detections import detect_logins, detect_access_denied, detect_iam_activity, detect_scheduled_tasks
from src.log_parser import parse_task


class Detections(unittest.TestCase):
    def setUp(self):
        self.win, self.aws = sample()

    def test_cross_noon_and_lockouts(self):
        rows = detect_logins(self.win.iloc[::-1])
        self.assertEqual(len(rows), 2)
        for f in rows:
            self.assertEqual((f["Failures"], f["Seconds"], f["LockoutSeen"]), (10, 18, True))
            self.assertFalse(f["SuccessAfter"])

    def test_success_scope(self):
        self.win.loc[11, "EventID"] = 4624
        self.win.loc[11, "TimeGenerated"] = self.win.loc[9, "TimeGenerated"] + pd.Timedelta(minutes=15)
        self.assertTrue(detect_logins(self.win)[0]["SuccessAfter"])
        self.win.loc[11, "Computer"] = "different"
        self.assertFalse(detect_logins(self.win)[0]["SuccessAfter"])

    def test_below_threshold(self):
        self.assertFalse(detect_logins(self.win.head(4)))

    def test_access(self):
        df = pd.concat([self.aws.head(1)] * 8, ignore_index=True)
        df["ErrorCode"] = "AccessDenied"
        self.assertEqual(detect_access_denied(df)[0]["Attempts"], 8)
        df.loc[:3, "SourceIpAddress"] = "192.0.2.2"
        self.assertFalse(detect_access_denied(df))

    def test_malformed_request(self):
        self.aws.loc[0, "RequestParameters"] = "bad"
        self.assertEqual(detect_iam_activity(self.aws)[0]["TargetUser"], "Unknown")

    def test_xml(self):
        self.assertEqual(parse_task("missing"), {})
        tasks = detect_scheduled_tasks(self.win)
        self.assertEqual(tasks[-1]["Commands"], [r"C:\Windows\System32\whoami.exe"])
