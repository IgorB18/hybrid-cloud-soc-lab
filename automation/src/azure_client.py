"""Optional read-only collection. Existing CSVs are never overwritten."""
from datetime import timedelta
import os
import pandas as pd
from azure.identity import InteractiveBrowserCredential
from azure.monitor.query import LogsQueryClient, LogsQueryStatus
from dotenv import load_dotenv


def collect(base):
    load_dotenv(base / ".env")
    folder = base / "data"
    folder.mkdir(exist_ok=True)
    targets = {name: folder / f"{name}_events.csv" for name in ("windows", "aws")}
    if any(path.exists() for path in targets.values()):
        raise FileExistsError("Existing export found. Run without --collect or archive both CSVs first.")
    workspace = os.environ["AZURE_WORKSPACE_ID"]
    credential = InteractiveBrowserCredential(tenant_id=os.environ["AZURE_TENANT_ID"])
    frames = {}
    with credential, LogsQueryClient(credential) as client:
        for name in targets:
            query = (base / "queries" / f"{name}.kql").read_text(encoding="utf-8")
            response = client.query_workspace(workspace, query, timespan=timedelta(days=30))
            if response.status != LogsQueryStatus.SUCCESS or not response.tables[0].rows:
                raise RuntimeError(f"{name}: empty or incomplete results. No exports written.")
            table = response.tables[0]
            frames[name] = pd.DataFrame(table.rows, columns=table.columns)
    for name, path in targets.items():
        frames[name].to_csv(path, index=False, mode="x")
