from pathlib import Path

import pandas as pd


COHORT_FILE = Path("data/processed/final_cohort.csv")
OUTPUT_FILE = Path("data/processed/domain_inventory.csv")

REQUIRED_COLUMNS = [
    "company_id",
    "current_legal_name",
    "official_domain",
    "size_category",
    "domain_relationship",
    "domain_evidence_url",
]


def main():
    if not COHORT_FILE.exists():
        raise FileNotFoundError(
            f"Final cohort file not found: {COHORT_FILE}"
        )

    cohort = pd.read_csv(COHORT_FILE, dtype=str).fillna("")

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in cohort.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    selected = cohort.loc[
        cohort["cohort_status"].str.strip().str.lower()
        == "selected"
    ].copy()

    expected_count = len(selected)

    if expected_count != 35:
        raise ValueError(
            f"Expected 35 selected companies, found {expected_count}"
        )

    inventory = selected[REQUIRED_COLUMNS].copy()

    inventory["official_domain"] = (
        inventory["official_domain"]
        .str.strip()
        .str.lower()
    )

    if inventory["company_id"].duplicated().any():
        raise ValueError("Duplicate company IDs found.")

    if inventory["official_domain"].eq("").any():
        raise ValueError("Missing official domains found.")

    if inventory["official_domain"].duplicated().any():
        raise ValueError("Duplicate official domains found.")

    if len(inventory) != expected_count:
        raise ValueError("Inventory row count does not match cohort.")

    ofss = inventory.loc[inventory["company_id"] == "C020"]

    if len(ofss) != 1:
        raise ValueError("Expected exactly one C020 OFSS record.")

    if ofss.iloc[0]["official_domain"] != "oracle.com":
        raise ValueError("Unexpected domain for C020 OFSS.")

    if not ofss.iloc[0]["domain_relationship"].strip():
        raise ValueError(
            "OFSS parent-domain attribution caveat is missing."
        )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    inventory.to_csv(
        OUTPUT_FILE,
        index=False,
        encoding="utf-8-sig",
    )

    print("Domain inventory generated successfully.")
    print("Selected companies:", len(inventory))
    print("Unique company IDs:", inventory["company_id"].nunique())
    print("Unique domains:", inventory["official_domain"].nunique())
    print("OFSS domain:", ofss.iloc[0]["official_domain"])
    print("Output:", OUTPUT_FILE)


if __name__ == "__main__":
    main()