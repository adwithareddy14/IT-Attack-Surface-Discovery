import pandas as pd
from pathlib import Path

# Load the complete 35-company cohort
cohort = pd.read_csv(
    "data/processed/final_cohort.csv",
    dtype=str
).fillna("")

# Cert Spotter status (existing 30-company coverage)
cert_status = pd.read_csv(
    "data/processed/ct_collection_coverage.csv",
    dtype=str
).fillna("")

cert_status = cert_status[
    ["company_id", "collection_status"]
].rename(columns={
    "collection_status": "certspotter_status"
})

# Latest CTLogs.dev status for each company
ctlogs_status = pd.read_csv(
    "data/raw/ctlogs_collection_status.csv",
    dtype=str
).fillna("")

ctlogs_status = (
    ctlogs_status
    .sort_values("observed_at_utc")
    .drop_duplicates("company_id", keep="last")
)

ctlogs_status = ctlogs_status[
    ["company_id", "status", "details"]
].rename(columns={
    "status": "ctlogs_status",
    "details": "ctlogs_details"
})

# Aggregate Cert Spotter observations
cert = pd.read_csv(
    "data/raw/ct_subdomains.csv",
    dtype=str
).fillna("")

cert_counts = cert.groupby("company_id").agg(
    certspotter_records=("subdomain", "size"),
    certspotter_unique_names=("subdomain", "nunique")
).reset_index()

# Aggregate CTLogs.dev observations
ctlogs = pd.read_csv(
    "data/raw/ctlogs_subdomains.csv",
    dtype=str
).fillna("")

ctlogs_counts = ctlogs.groupby("company_id").agg(
    ctlogs_records=("subdomain", "size"),
    ctlogs_unique_names=("subdomain", "nunique")
).reset_index()

# Combine all information
report = cohort[
    ["company_id", "current_legal_name", "official_domain",
     "size_category", "domain_relationship"]
].copy()

for frame in [
    cert_status,
    ctlogs_status,
    cert_counts,
    ctlogs_counts
]:
    report = report.merge(frame, on="company_id", how="left")

# Fill missing status and count values
status_columns = [
    "certspotter_status",
    "ctlogs_status",
    "ctlogs_details"
]

for column in status_columns:
    report[column] = report[column].fillna("not_attempted")

count_columns = [
    "certspotter_records",
    "certspotter_unique_names",
    "ctlogs_records",
    "ctlogs_unique_names"
]

for column in count_columns:
    report[column] = report[column].fillna(0).astype(int)

# Calculate unique names across both sources per company
cert_names = cert.groupby("company_id")["subdomain"].apply(set)
ctlogs_names = ctlogs.groupby("company_id")["subdomain"].apply(set)

combined_counts = {}

for company_id in report["company_id"]:
    names = (
        cert_names.get(company_id, set())
        | ctlogs_names.get(company_id, set())
    )
    combined_counts[company_id] = len(names)

report["combined_unique_dns_names"] = (
    report["company_id"].map(combined_counts)
)

# Save separate report
output = Path("data/processed/combined_ct_coverage.csv")
report.to_csv(output, index=False)

print("Combined CT coverage report created.")
print("Companies:", len(report))
print("Unique company IDs:", report["company_id"].nunique())
print("Companies with CT observations:",
      (report["combined_unique_dns_names"] > 0).sum())
print("Companies without CT observations:",
      (report["combined_unique_dns_names"] == 0).sum())
print("Cert Spotter records:", report["certspotter_records"].sum())
print("CTLogs.dev records:", report["ctlogs_records"].sum())
print("Combined unique company-DNS pairs:",
      report["combined_unique_dns_names"].sum())
print("Output:", output)