
import pandas as pd
from pathlib import Path

CORRELATION = Path("data/processed/ip_cve_correlation.csv")
COHORT = Path("data/processed/final_cohort.csv")
OUTPUT = Path("data/processed/company_severity.csv")

corr = pd.read_csv(CORRELATION, dtype=str).fillna("")
cohort = pd.read_csv(COHORT, dtype=str).fillna("")

required_corr = [
    "ip_address", "company_ids", "cve_id",
    "severity", "evidence_status"
]
required_cohort = [
    "company_id", "current_legal_name", "size_category"
]

for col in required_corr:
    if col not in corr.columns:
        raise ValueError(f"Missing correlation column: {col}")

for col in required_cohort:
    if col not in cohort.columns:
        raise ValueError(f"Missing cohort column: {col}")

if cohort["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs in cohort")

corr["company_id"] = corr["company_ids"].str.split(";")
expanded = corr.explode("company_id")
expanded["company_id"] = expanded["company_id"].str.strip()
expanded = expanded[expanded["company_id"] != ""]

expanded["severity"] = expanded["severity"].str.upper()

expected = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
unexpected = set(expanded["severity"]) - expected
if unexpected:
    raise ValueError(f"Unexpected severity values: {unexpected}")

merged = expanded.merge(
    cohort[required_cohort],
    on="company_id",
    how="left",
    indicator=True
)

if (merged["_merge"] != "both").any():
    raise ValueError("Some company associations are not in the cohort")

merged = merged.drop(columns="_merge")

# Aggregate each severity and evidence classification by company.
severity = (
    merged.pivot_table(
        index="company_id",
        columns="severity",
        values="cve_id",
        aggfunc="count",
        fill_value=0
    )
    .reset_index()
)

severity.columns.name = None

evidence = (
    merged.pivot_table(
        index="company_id",
        columns="evidence_status",
        values="cve_id",
        aggfunc="count",
        fill_value=0
    )
    .reset_index()
)

evidence.columns.name = None

result = cohort[required_cohort].merge(
    severity, on="company_id", how="left"
).merge(
    evidence, on="company_id", how="left"
)

count_columns = [
    col for col in result.columns
    if col not in required_cohort
]

result[count_columns] = result[count_columns].fillna(0).astype(int)

for col in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
    if col not in result.columns:
        result[col] = 0

result["total_ip_cve_observations"] = result[
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
].sum(axis=1)

result["high_critical_observations"] = (
    result["CRITICAL"] + result["HIGH"]
)

result["cve_observation_status"] = result[
    "total_ip_cve_observations"
].apply(
    lambda x: "CVE observations present"
    if x > 0 else "No CVE observations returned"
)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("Company severity dataset created.")
print("Output:", OUTPUT.resolve())
print("Companies:", len(result))
print("Companies with CVE observations:",
      (result["total_ip_cve_observations"] > 0).sum())
print("Companies without CVE observations:",
      (result["total_ip_cve_observations"] == 0).sum())
print("\nSeverity totals:")
print(result[["CRITICAL", "HIGH", "MEDIUM", "LOW"]].sum())
print("\nTop companies by high/critical observations:")
print(
    result.sort_values(
        "high_critical_observations", ascending=False
    )[
        [
            "company_id",
            "current_legal_name",
            "size_category",
            "CRITICAL",
            "HIGH",
            "high_critical_observations",
        ]
    ].head(10).to_string(index=False)
)
