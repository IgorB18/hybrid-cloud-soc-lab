from html import unescape
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import pandas as pd


class LogParser:
    def __init__(self, data_dir):
        self.folder = Path(data_dir)

    def _read(self, name, required):
        path = self.folder / f"{name}_events.csv"
        df = pd.read_csv(path, dtype="string", encoding="utf-8-sig",
                         keep_default_na=False, na_values=["", "-"])
        missing = set(required + ["TimeGenerated"]) - set(df.columns)
        if missing or df.empty:
            raise ValueError(f"{name}: empty export or missing columns {sorted(missing)}")
        df["TimeGenerated"] = pd.to_datetime(df["TimeGenerated"], utc=True, format="mixed")
        if df["TimeGenerated"].isna().any():
            raise ValueError(f"{name}: missing timestamps")
        return df.sort_values("TimeGenerated", kind="stable").reset_index(drop=True)

    def parse_windows(self):
        df = self._read("windows", ["Computer", "EventID", "TargetUserName", "EventData"])
        df["EventID"] = pd.to_numeric(df["EventID"]).astype("Int64")
        return df

    def parse_aws(self):
        df = self._read("aws", ["AwsEventId", "EventName", "EventSource", "UserIdentityArn",
                                "SessionIssuerUserName", "SourceIpAddress", "ErrorCode",
                                "RequestParameters"])
        ids = df["AwsEventId"]
        return df.loc[~(ids.notna() & ids.duplicated())].reset_index(drop=True)


def parse_task(value):
    """Handle raw and escaped Task XML inside the exported EventData."""
    text = str(value)
    for _ in range(3):
        match = re.search(r"<Task\b[^>]*>.*?</Task>", text, re.S)
        if match:
            try:
                root = ET.fromstring(match.group())
            except ET.ParseError:
                return {}
            return {
                "Task": root.findtext(".//{*}URI") or "Unknown",
                "RunAs": root.findtext(".//{*}Principal/{*}UserId") or "Unknown",
                "Commands": [e.text.strip() for e in root.findall(".//{*}Exec/{*}Command")
                             if e.text and e.text.strip()]
            }
        text = unescape(text)
    return {}
