
import pandas as pd
from pathlib import Path

CORRELATION = Path("data/processed/ip_cve_correlation.csv")
COHORT = Path("data/processed/final_cohort.csv")
OUTPUT = Path("data/processed/severity_analysis.csv")

correlation = pd.read_csv(CORRELATION, dtype=str).fillna("")
cohort = pd.read_csv(COHORT, dtype=str).fillna("")

required_corr = [
    "ip_address", "company_ids", "cve_id",
    "severity", "evidence_status"
]
required_cohort = ["company_id", "size_category"]

for col in required_corr:
    if col not in correlation.columns:
        raise ValueError(f"Missing correlation column: {col}")

for col in required_cohort:
    if col not in cohort.columns:
        raise ValueError(f"Missing cohort column: {col}")

if cohort["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs in cohort")

# Expand company associations before joining cohort metadata.
correlation["company_id"] = correlation["company_ids"].str.split(";")
expanded = correlation.explode("company_id")
expanded["company_id"] = expanded["company_id"].str.strip()
expanded = expanded[expanded["company_id"] != ""]

merged = expanded.merge(
    cohort[["company_id", "size_category"]],
    on="company_id",
    how="left",
    indicator=True
)

unmatched = merged[merged["_merge"] != "both"]

if not unmatched.empty:
    raise ValueError(
        f"{len(unmatched)} company associations did not match the cohort"
    )

merged = merged.drop(columns="_merge")

# Validate severity and evidence labels.
expected_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
observed_severities = set(merged["severity"].str.upper())

unexpected = observed_severities - expected_severities
if unexpected:
    raise ValueError(f"Unexpected severity values: {unexpected}")

if (merged["evidence_status"] == "").any():
    raise ValueError("Missing evidence classifications")

# Group company-associated IP-CVE observations.
result = (
    merged.groupby(
        ["size_category", "severity", "evidence_status"],
        dropna=False
    )
    .agg(
        ip_cve_observations=("cve_id", "size"),
        distinct_cves=("cve_id", "nunique"),
        distinct_ips=("ip_address", "nunique"),
        companies=("company_id", "nunique"),
    )
    .reset_index()
)

result["severity"] = result["severity"].str.upper()

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("Severity analysis dataset created.")
print("Output:", OUTPUT.resolve())
print("Source IP-CVE observations:", len(correlation))
print("Company-associated observations:", len(merged))
print("Companies represented:", merged["company_id"].nunique())
print("Severity categories:", sorted(observed_severities))
print()
print(result.to_string(index=False))

print("\nEvidence totals:")
print(
    result.groupby("evidence_status")["ip_cve_observations"]
    .sum()
    .to_string()
)
