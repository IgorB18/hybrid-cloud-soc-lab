import pandas as pd
from pathlib import Path


class LogParser:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)

    def load_csv(self, filename: str) -> pd.DataFrame:
        filepath = self.data_dir / filename

        if not filepath.exists():
            raise FileNotFoundError(f"File not found: {filepath}")

        df = pd.read_csv(filepath, low_memory=False)

        if df.empty:
            raise ValueError(f"No events found in {filename}")

        return df

    def normalise(self, df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()

        df.replace(["-", "", "N/A"], pd.NA, inplace=True)

        df["TimeGenerated"] = pd.to_datetime(
            df["TimeGenerated"],
            utc=True,
            errors="coerce",
            format="mixed"
        )

        invalid_dates = df["TimeGenerated"].isna().sum()

        if invalid_dates:
            raise ValueError(
                f"Found {invalid_dates} invalid timestamps"
            )

        return df.sort_values("TimeGenerated").reset_index(drop=True)

    def validate_columns(self, df, required_columns):
        missing = set(required_columns) - set(df.columns)

        if missing:
            raise ValueError(f"Missing columns: {missing}")

    def parse_windows(self) -> pd.DataFrame:
        df = self.load_csv("windows_events.csv")

        self.validate_columns(df, [
            "TimeGenerated",
            "EventID",
            "Computer",
            "TargetUserName",
            "IpAddress",
            "LogonType"
        ])

        df = self.normalise(df)

        df["EventID"] = pd.to_numeric(
            df["EventID"], errors="raise"
        ).astype("Int64")

        return df

    def parse_aws(self) -> pd.DataFrame:
        df = self.load_csv("aws_events.csv")

        self.validate_columns(df, [
            "TimeGenerated",
            "AwsEventId",
            "EventName",
            "EventSource",
            "SourceIpAddress"
        ])

        df = self.normalise(df)

        duplicates = (
            df["AwsEventId"].notna()
            & df["AwsEventId"].duplicated()
        )

        return df.loc[~duplicates].reset_index(drop=True)