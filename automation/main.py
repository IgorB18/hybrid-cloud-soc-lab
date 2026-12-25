from pathlib import Path

from src.azure_client import AzureClient


BASE_DIR = Path(__file__).resolve().parent
QUERY_DIR = BASE_DIR / "queries"
DATA_DIR = BASE_DIR / "data"


def load_query(filename: str) -> str:
    return (QUERY_DIR / filename).read_text(encoding="utf-8")


def export_logs(azure: AzureClient, query_file: str, output_file: str):
    print(f"Retrieving {query_file}...")

    query = load_query(query_file)
    results = azure.run_query(query)

    if results.empty:
        print("No events found.")
        return

    output_path = DATA_DIR / output_file

    results.to_csv(output_path, index=False)

    print(f"Saved {len(results):,} events to {output_file}")


def main():
    DATA_DIR.mkdir(exist_ok=True)

    azure = AzureClient()

    export_logs(azure, "windows.kql", "windows_events.csv")
    export_logs(azure, "aws.kql", "aws_events.csv")


if __name__ == "__main__":
    main()