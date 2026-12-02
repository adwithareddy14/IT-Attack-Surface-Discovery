
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "data" / "processed" / "final_cohort.csv"
OUTPUT = ROOT / "data" / "processed" / "domain_inventory.csv"


def main():
    data = pd.read_csv(SOURCE, dtype=str).fillna("")

    columns = [
        "company_id",
        "current_legal_name",
        "official_domain",
        "size_category",
        "domain_relationship",
        "domain_evidence_url",
    ]

    missing = [col for col in columns if col not in data.columns]
    if missing:
        raise ValueError(f"Missing columns: {missing}")

    inventory = data[columns].copy()
    inventory["official_domain"] = (
        inventory["official_domain"].str.strip().str.lower()
    )

    if len(inventory) != 30:
        raise ValueError(f"Expected 30 companies, found {len(inventory)}")

    if inventory["company_id"].duplicated().any():
        raise ValueError("Duplicate company IDs found")

    if inventory["official_domain"].eq("").any():
        raise ValueError("Empty domain found")

    if inventory["official_domain"].nunique() != 30:
        raise ValueError("Duplicate domains found")

    inventory.to_csv(OUTPUT, index=False)

    print("Domain inventory created successfully.")
    print("Companies:", len(inventory))
    print("Unique domains:", inventory["official_domain"].nunique())
    print("Output:", OUTPUT)


if __name__ == "__main__":
    main()
