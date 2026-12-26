import unittest
from src.scoring import score
from src.demo import sample
from main import analyse


class Scoring(unittest.TestCase):
    def test_success_escalates(self):
        event = dict(Kind="Login burst", SuccessAfter=True, LockoutSeen=True)
        self.assertEqual(score(event)["Priority"], "High")

    def test_demo(self):
        findings = analyse(*sample())
        self.assertEqual([f["Score"] for f in findings], [65,65,60,60,55,55,55,10,10])

    def test_wrong_path(self):
        event = dict(Kind="Task creation", SystemPrivileges=True, RunAs="SYSTEM",
                     Task=r"\Microsoft\Windows\Defrag\ScheduledDefrag", Commands=[r"C:\Temp\defrag.exe"])
        self.assertEqual(score(event)["Score"], 65)
