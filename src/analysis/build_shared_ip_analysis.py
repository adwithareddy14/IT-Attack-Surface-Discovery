
import pandas as pd
from pathlib import Path

BASE = Path("data")
ASN_FILE = BASE / "raw/ip_asn_observations.csv"
SHODAN_FILE = BASE / "raw/shodan_internetdb_observations.csv"
COHORT_FILE = BASE / "processed/final_cohort.csv"

IP_OUTPUT = BASE / "processed/shared_ip_inventory.csv"
SUMMARY_OUTPUT = BASE / "processed/shared_ip_summary.csv"

asn = pd.read_csv(ASN_FILE, dtype=str).fillna("")
shodan = pd.read_csv(SHODAN_FILE, dtype=str).fillna("")
cohort = pd.read_csv(COHORT_FILE, dtype=str).fillna("")

if cohort["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs in cohort")

valid_ids = set(cohort["company_id"])
name_map = dict(zip(cohort["company_id"], cohort["current_legal_name"]))


def split_ids(value):
    if not str(value).strip():
        return []
    return sorted({
        item.strip()
        for item in str(value).split(";")
        if item.strip() in valid_ids
    })


# Build one IP-to-company association table from ASN data.
asn_rows = []

for _, row in asn.iterrows():
    ids = split_ids(row["company_ids"])
    for company_id in ids:
        asn_rows.append({
            "ip_address": row["ip_address"],
            "company_id": company_id,
            "company_name": name_map[company_id],
            "asn_lookup_status": row["lookup_status"],
            "origin_asns": row["origin_asns"],
            "asn_holders": row["asn_holders"],
        })

asn_map = pd.DataFrame(asn_rows)

if asn_map.empty:
    raise ValueError("No ASN company-IP associations found")

asn_map = asn_map.drop_duplicates(["ip_address", "company_id"])

# Add Shodan status for the same IP, if available.
shodan_status = shodan[
    ["ip_address", "lookup_status", "ports", "cpes", "cves"]
].drop_duplicates("ip_address").rename(
    columns={
        "lookup_status": "shodan_lookup_status",
        "ports": "shodan_ports",
        "cpes": "shodan_cpes",
        "cves": "shodan_cves",
    }
)

inventory = asn_map.merge(
    shodan_status,
    on="ip_address",
    how="left"
)

# Count selected companies associated with each IP.
ip_summary = (
    inventory.groupby("ip_address")
    .agg(
        associated_company_count=("company_id", "nunique"),
        company_ids=(
            "company_id",
            lambda x: ";".join(sorted(set(x)))
        ),
        company_names=(
            "company_name",
            lambda x: ";".join(sorted(set(x)))
        ),
        asn_lookup_statuses=(
            "asn_lookup_status",
            lambda x: ";".join(sorted(set(x)))
        ),
        origin_asns=(
            "origin_asns",
            lambda x: ";".join(sorted({
                item.strip()
                for value in x
                for item in str(value).split(";")
                if item.strip()
            }))
        ),
        asn_holders=(
            "asn_holders",
            lambda x: ";".join(sorted({
                item.strip()
                for value in x
                for item in str(value).split(";")
                if item.strip()
            }))
        ),
        shodan_lookup_status=("shodan_lookup_status", "first"),
        shodan_ports=("shodan_ports", "first"),
        shodan_cpes=("shodan_cpes", "first"),
        shodan_cves=("shodan_cves", "first"),
    )
    .reset_index()
)

ip_summary["attribution_category"] = ip_summary[
    "associated_company_count"
].apply(
    lambda count: "Shared across selected companies"
    if count > 1 else "Associated with one selected company"
)

# Summary metrics.
total_ips = len(ip_summary)
shared = ip_summary[
    ip_summary["associated_company_count"] > 1
]
single = ip_summary[
    ip_summary["associated_company_count"] == 1
]

summary_rows = [
    {
        "metric": "Unique IP addresses in ASN dataset",
        "value": total_ips
    },
    {
        "metric": "IPs associated with one selected company",
        "value": len(single)
    },
    {
        "metric": "IPs associated with multiple selected companies",
        "value": len(shared)
    },
    {
        "metric": "Company-IP associations",
        "value": len(inventory)
    },
    {
        "metric": "Shared IP company associations",
        "value": int(
            shared["associated_company_count"].sum()
        )
    },
    {
        "metric": "Maximum companies associated with one IP",
        "value": int(
            ip_summary["associated_company_count"].max()
        )
    },
]

summary = pd.DataFrame(summary_rows)

# Validate association counts.
if ip_summary["ip_address"].duplicated().any():
    raise ValueError("Duplicate IPs in final inventory")

if len(inventory) != len(asn_map):
    raise ValueError("Company-IP association count changed unexpectedly")

IP_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
ip_summary.to_csv(IP_OUTPUT, index=False)
summary.to_csv(SUMMARY_OUTPUT, index=False)

print("Shared-IP analysis created.")
print("IP inventory:", IP_OUTPUT.resolve())
print("Summary:", SUMMARY_OUTPUT.resolve())
print("Unique IPs:", total_ips)
print("Single-company IPs:", len(single))
print("Shared IPs:", len(shared))
print("Company-IP associations:", len(inventory))
print("\nShared IPs by number of associated companies:")
print(
    shared["associated_company_count"]
    .value_counts()
    .sort_index()
    .to_string()
)
print("\nShodan status among shared IPs:")
print(
    shared["shodan_lookup_status"]
    .fillna("not_found_in_shodan_file")
    .value_counts()
    .to_string()
)
print("\nSummary:")
print(summary.to_string(index=False))
