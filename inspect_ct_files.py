import pandas as pd
from pathlib import Path

files = [
    Path("data/processed/domain_inventory.csv"),
    Path("data/raw/ct_subdomains.csv"),
    Path("data/raw/ct_collection_status.csv"),
    Path("data/processed/ct_collection_coverage.csv"),
]

for file in files:
    print("\n" + "=" * 65)
    print("FILE:", file)

    if not file.exists():
        print("FILE NOT FOUND")
        continue

    df = pd.read_csv(file, dtype=str).fillna("")

    print("ROWS:", len(df))
    print("COLUMNS:", df.columns.tolist())
    print("\nFIRST 3 ROWS:")
    print(df.head(3).to_string(index=False))