import os
from datetime import timedelta

import pandas as pd
from dotenv import load_dotenv
from azure.identity import InteractiveBrowserCredential
from azure.monitor.query import LogsQueryClient, LogsQueryStatus

load_dotenv()


class AzureClient:
    def __init__(self):
        self.workspace_id = os.environ["AZURE_WORKSPACE_ID"]
        self.tenant_id = os.environ["AZURE_TENANT_ID"]

        self.credential = InteractiveBrowserCredential(
            tenant_id=self.tenant_id
        )

        self.client = LogsQueryClient(self.credential)

    def run_query(self, query: str, days: int = 30) -> pd.DataFrame:
        response = self.client.query_workspace(
            workspace_id=self.workspace_id,
            query=query,
            timespan=timedelta(days=days)
        )

        if response.status != LogsQueryStatus.SUCCESS:
            raise RuntimeError(
                f"Query incomplete: {response.partial_error}"
            )

        table = response.tables[0]

        return pd.DataFrame(
            data=table.rows,
            columns=table.columns
        )