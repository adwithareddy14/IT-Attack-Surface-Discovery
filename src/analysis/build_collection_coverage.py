
import pandas as pd
from pathlib import Path

BASE = Path("data")
COHORT_FILE = BASE / "processed/final_cohort.csv"
CT_FILE = BASE / "processed/combined_ct_coverage.csv"
DNS_FILE = BASE / "raw/dns_ip_observations.csv"
ASN_FILE = BASE / "raw/ip_asn_observations.csv"
SHODAN_FILE = BASE / "raw/shodan_internetdb_observations.csv"
OUTPUT = BASE / "processed/collection_coverage.csv"


def split_ids(value):
    if pd.isna(value) or not str(value).strip():
        return []
    return [
        item.strip()
        for item in str(value).split(";")
        if item.strip()
    ]


def require_columns(df, columns, filename):
    missing = set(columns) - set(df.columns)
    if missing:
        raise ValueError(f"{filename}: missing columns {sorted(missing)}")


cohort = pd.read_csv(COHORT_FILE, dtype=str).fillna("")
ct = pd.read_csv(CT_FILE, dtype=str).fillna("")
dns = pd.read_csv(DNS_FILE, dtype=str).fillna("")
asn = pd.read_csv(ASN_FILE, dtype=str).fillna("")
shodan = pd.read_csv(SHODAN_FILE, dtype=str).fillna("")

require_columns(
    cohort,
    ["company_id", "current_legal_name", "size_category",
     "official_domain", "domain_relationship"],
    COHORT_FILE
)
require_columns(
    ct,
    ["company_id", "certspotter_status", "ctlogs_status",
     "certspotter_records", "ctlogs_records",
     "combined_unique_dns_names"],
    CT_FILE
)
require_columns(
    dns,
    ["company_id", "subdomain", "record_type",
     "record_value", "lookup_status"],
    DNS_FILE
)
require_columns(
    asn,
    ["ip_address", "company_ids", "lookup_status",
     "holder_lookup_status"],
    ASN_FILE
)
require_columns(
    shodan,
    ["ip_address", "company_ids", "lookup_status"],
    SHODAN_FILE
)

if cohort["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs in cohort")

company_ids = set(cohort["company_id"])

# CT collection coverage.
if ct["company_id"].duplicated().any():
    raise ValueError("Duplicate company rows in CT coverage")

ct = ct[
    [
        "company_id", "certspotter_status", "ctlogs_status",
        "certspotter_records", "ctlogs_records",
        "combined_unique_dns_names"
    ]
].copy()

# DNS lookup coverage.
dns["lookup_status"] = dns["lookup_status"].str.lower()
dns_summary = (
    dns.groupby("company_id")
    .agg(
        dns_observations=("subdomain", "size"),
        dns_unique_subdomains=("subdomain", "nunique"),
        dns_successful_records=(
            "lookup_status", lambda x: (x == "success").sum()
        ),
        dns_unsuccessful_records=(
            "lookup_status", lambda x: (x != "success").sum()
        ),
        dns_successful_a_aaaa_records=(
            "record_type",
            lambda x: (
                (x.isin(["A", "AAAA"])) &
                (dns.loc[x.index, "lookup_status"] == "success")
            ).sum()
        ),
    )
    .reset_index()
)

# ASN coverage: explode company IDs into company-IP associations.
asn["company_id"] = asn["company_ids"].apply(split_ids)
asn = asn.explode("company_id")
asn["company_id"] = asn["company_id"].fillna("").str.strip()
asn = asn[asn["company_id"] != ""].copy()
asn["lookup_status"] = asn["lookup_status"].str.lower()
asn["holder_lookup_status"] = asn["holder_lookup_status"].str.lower()

asn_summary = (
    asn.groupby("company_id")
    .agg(
        asn_ip_associations=("ip_address", "nunique"),
        asn_successful_ip_associations=(
            "lookup_status", lambda x: (x == "success").sum()
        ),
        asn_unsuccessful_ip_associations=(
            "lookup_status", lambda x: (x != "success").sum()
        ),
        asn_holder_successes=(
            "holder_lookup_status", lambda x: (x == "success").sum()
        ),
    )
    .reset_index()
)

# Shodan coverage: explode company IDs into company-IP associations.
shodan["company_id"] = shodan["company_ids"].apply(split_ids)
shodan = shodan.explode("company_id")
shodan["company_id"] = shodan["company_id"].fillna("").str.strip()
shodan = shodan[shodan["company_id"] != ""].copy()
shodan["lookup_status"] = shodan["lookup_status"].str.lower()

shodan_summary = (
    shodan.groupby("company_id")
    .agg(
        shodan_ip_associations=("ip_address", "nunique"),
        shodan_successful_responses=(
            "lookup_status", lambda x: (x == "success").sum()
        ),
        shodan_no_data_responses=(
            "lookup_status", lambda x: (x == "no_data").sum()
        ),
        shodan_other_status_responses=(
            "lookup_status",
            lambda x: (~x.isin(["success", "no_data"])).sum()
        ),
    )
    .reset_index()
)

# Assemble all 35 companies, retaining zero-observation companies.
result = cohort[
    [
        "company_id", "current_legal_name", "size_category",
        "official_domain", "domain_relationship"
    ]
].copy()

for frame in [ct, dns_summary, asn_summary, shodan_summary]:
    result = result.merge(frame, on="company_id", how="left")

numeric_columns = [
    "certspotter_records", "ctlogs_records",
    "combined_unique_dns_names",
    "dns_observations", "dns_unique_subdomains",
    "dns_successful_records", "dns_unsuccessful_records",
    "dns_successful_a_aaaa_records",
    "asn_ip_associations", "asn_successful_ip_associations",
    "asn_unsuccessful_ip_associations", "asn_holder_successes",
    "shodan_ip_associations", "shodan_successful_responses",
    "shodan_no_data_responses", "shodan_other_status_responses"
]

for col in numeric_columns:
    result[col] = pd.to_numeric(result[col], errors="coerce").fillna(0)

# Percentages are NA when their denominator is zero.
result["dns_success_rate_percent"] = (
    result["dns_successful_records"] /
    result["dns_observations"].replace(0, float("nan")) * 100
)

result["asn_success_rate_percent"] = (
    result["asn_successful_ip_associations"] /
    result["asn_ip_associations"].replace(0, float("nan")) * 100
)

result["shodan_response_success_percent"] = (
    result["shodan_successful_responses"] /
    result["shodan_ip_associations"].replace(0, float("nan")) * 100
)

result["shodan_no_data_percent"] = (
    result["shodan_no_data_responses"] /
    result["shodan_ip_associations"].replace(0, float("nan")) * 100
)

# Preserve collection limitations explicitly.
result["domain_attribution_status"] = result[
    "domain_relationship"
].apply(
    lambda x: "Parent-domain attribution limitation"
    if x.strip() else "Selected company domain"
)

result["shodan_coverage_status"] = result.apply(
    lambda row: (
        "No attributable IP associations"
        if row["shodan_ip_associations"] == 0
        else "Responses include no_data"
        if row["shodan_no_data_responses"] > 0
        else "All queried IPs returned indexed data"
    ),
    axis=1
)

# Validate company IDs and row counts.
if len(result) != len(cohort):
    raise ValueError("Output row count differs from cohort")

if result["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs in output")

if set(result["company_id"]) != company_ids:
    raise ValueError("Output company IDs do not match cohort")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("Collection coverage dataset created.")
print("Output:", OUTPUT.resolve())
print("Companies:", len(result))
print("Companies with CT names:",
      (result["combined_unique_dns_names"] > 0).sum())
print("Companies with DNS observations:",
      (result["dns_observations"] > 0).sum())
print("Companies with ASN associations:",
      (result["asn_ip_associations"] > 0).sum())
print("Companies with Shodan associations:",
      (result["shodan_ip_associations"] > 0).sum())
print("\nDNS lookup statuses:")
print(dns["lookup_status"].value_counts().to_string())
print("\nASN lookup statuses:")
print(asn["lookup_status"].value_counts().to_string())
print("\nShodan lookup statuses:")
print(shodan["lookup_status"].value_counts().to_string())
print("\nShodan coverage by company size:")
print(
    result.groupby("size_category")[
        [
            "shodan_ip_associations",
            "shodan_successful_responses",
            "shodan_no_data_responses"
        ]
    ].sum().to_string()
)
