
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
PROCESSED = DATA / "processed"
RAW = DATA / "raw"

def load(path):
    return pd.read_csv(path, dtype=str).fillna("")

def explode_companies(df):
    out = df.copy()
    out["company_id"] = out["company_ids"].str.split(";")
    out = out.explode("company_id")
    out["company_id"] = out["company_id"].str.strip()
    return out[out["company_id"] != ""].copy()

def count_status(df, column, status):
    return (df[column] == status).sum()

# 1. Cohort: preserve all selected companies.
cohort = load(PROCESSED / "final_cohort.csv")
assert cohort["company_id"].nunique() == 35
result = cohort.copy()

# 2. CT coverage.
ct = load(PROCESSED / "combined_ct_coverage.csv")
ct_cols = [
    "company_id", "certspotter_status", "ctlogs_status",
    "ctlogs_details", "certspotter_records",
    "certspotter_unique_names", "ctlogs_records",
    "ctlogs_unique_names", "combined_unique_dns_names"
]
result = result.merge(ct[ct_cols], on="company_id", how="left",
                      validate="one_to_one")

# 3. DNS metrics.
dns = load(RAW / "dns_ip_observations.csv")
dns["is_success"] = dns["lookup_status"] == "success"
dns["is_ip"] = dns["record_type"].isin(["A", "AAAA"])
dns["is_success_ip"] = dns["is_success"] & dns["is_ip"]

dns_rows = []
for company_id, group in dns.groupby("company_id"):
    successful_ips = group[group["is_success_ip"]]
    dns_rows.append({
        "company_id": company_id,
        "dns_observation_rows": len(group),
        "dns_unique_subdomains": group["subdomain"].nunique(),
        "dns_successful_records": int(group["is_success"].sum()),
        "dns_successful_ip_records": int(group["is_success_ip"].sum()),
        "dns_unique_ip_values": successful_ips["record_value"].nunique(),
        "dns_no_answer": count_status(group, "lookup_status", "no_answer"),
        "dns_nxdomain": count_status(group, "lookup_status", "nxdomain"),
        "dns_no_nameservers": count_status(group, "lookup_status", "no_nameservers"),
        "dns_timeout": count_status(group, "lookup_status", "timeout"),
    })

result = result.merge(pd.DataFrame(dns_rows), on="company_id",
                      how="left", validate="one_to_one")

# 4. ASN metrics. company_ids may contain multiple company IDs.
asn = explode_companies(load(RAW / "ip_asn_observations.csv"))
asn_rows = []
for company_id, group in asn.groupby("company_id"):
    asn_rows.append({
        "company_id": company_id,
        "asn_unique_ips": group["ip_address"].nunique(),
        "asn_unique_origin_asns": group.loc[
            group["origin_asns"] != "", "origin_asns"
        ].nunique(),
        "asn_no_asn_ip_count": count_status(group, "lookup_status", "no_asn"),
        "asn_holder_success_count": count_status(
            group, "holder_lookup_status", "success"
        ),
    })

result = result.merge(pd.DataFrame(asn_rows), on="company_id",
                      how="left", validate="one_to_one")

# 5. Shodan InternetDB metrics.
shodan = explode_companies(load(RAW / "shodan_internetdb_observations.csv"))
shodan_rows = []
for company_id, group in shodan.groupby("company_id"):
    shodan_rows.append({
        "company_id": company_id,
        "shodan_unique_ips": group["ip_address"].nunique(),
        "shodan_success_ips": group.loc[
            group["lookup_status"] == "success", "ip_address"
        ].nunique(),
        "shodan_no_data_ips": group.loc[
            group["lookup_status"] == "no_data", "ip_address"
        ].nunique(),
        "shodan_ips_with_ports": group.loc[
            group["ports"] != "", "ip_address"
        ].nunique(),
        "shodan_ips_with_cpes": group.loc[
            group["cpes"] != "", "ip_address"
        ].nunique(),
        "shodan_cve_bearing_ips": group.loc[
            group["cves"] != "", "ip_address"
        ].nunique(),
    })

result = result.merge(pd.DataFrame(shodan_rows), on="company_id",
                      how="left", validate="one_to_one")

# 6. Extracted Shodan CVE inventory.
inventory = explode_companies(load(PROCESSED / "shodan_cve_inventory.csv"))
inventory = inventory.drop_duplicates(
    ["company_id", "ip_address", "cve_id"]
)

inventory_rows = []
for company_id, group in inventory.groupby("company_id"):
    inventory_rows.append({
        "company_id": company_id,
        "company_ip_cve_observations": len(group),
        "company_unique_cves": group["cve_id"].nunique(),
        "company_cve_bearing_ips": group["ip_address"].nunique(),
    })

result = result.merge(pd.DataFrame(inventory_rows), on="company_id",
                      how="left", validate="one_to_one")

# 7. CVE correlation and evidence-status metrics.
corr = explode_companies(load(PROCESSED / "ip_cve_correlation.csv"))
corr = corr.drop_duplicates(["company_id", "ip_address", "cve_id"])

corr_rows = []
for company_id, group in corr.groupby("company_id"):
    high_critical = group[group["severity"].str.upper().isin(
        ["HIGH", "CRITICAL"]
    )]

    row = {
        "company_id": company_id,
        "correlation_ip_cve_observations": len(group),
        "correlation_unique_cves": group["cve_id"].nunique(),
        "high_critical_ip_cve_observations": len(high_critical),
        "high_critical_unique_cves": high_critical["cve_id"].nunique(),
    }

    for status in [
        "CONFIGURATION_MATCH_CANDIDATE",
        "NO_MATCH",
        "CONFIGURATION_NOT_SATISFIED",
        "NEEDS_MANUAL_REVIEW",
    ]:
        key = {
            "CONFIGURATION_MATCH_CANDIDATE": "configuration_match_candidates",
            "NO_MATCH": "no_match_observations",
            "CONFIGURATION_NOT_SATISFIED": "configuration_not_satisfied",
            "NEEDS_MANUAL_REVIEW": "manual_review_observations",
        }[status]
        row[key] = count_status(group, "evidence_status", status)

    corr_rows.append(row)

result = result.merge(pd.DataFrame(corr_rows), on="company_id",
                      how="left", validate="one_to_one")

# 8. Fill absent observation counts with zero, not missing company rows.
count_columns = [
    "certspotter_records", "certspotter_unique_names",
    "ctlogs_records", "ctlogs_unique_names", "combined_unique_dns_names",
    "dns_observation_rows", "dns_unique_subdomains",
    "dns_successful_records", "dns_successful_ip_records",
    "dns_unique_ip_values", "dns_no_answer", "dns_nxdomain",
    "dns_no_nameservers", "dns_timeout",
    "asn_unique_ips", "asn_unique_origin_asns",
    "asn_no_asn_ip_count", "asn_holder_success_count",
    "shodan_unique_ips", "shodan_success_ips", "shodan_no_data_ips",
    "shodan_ips_with_ports", "shodan_ips_with_cpes",
    "shodan_cve_bearing_ips",
    "company_ip_cve_observations", "company_unique_cves",
    "company_cve_bearing_ips",
    "correlation_ip_cve_observations", "correlation_unique_cves",
    "high_critical_ip_cve_observations", "high_critical_unique_cves",
    "configuration_match_candidates", "no_match_observations",
    "configuration_not_satisfied", "manual_review_observations",
]

for column in count_columns:
    if column not in result.columns:
        result[column] = 0
    result[column] = pd.to_numeric(result[column], errors="coerce").fillna(0).astype(int)

# 9. Validate cohort integrity and correlation totals.
assert len(result) == 35
assert result["company_id"].nunique() == 35
assert set(result["company_id"]) == set(cohort["company_id"])
assert result["correlation_ip_cve_observations"].sum() == len(corr.drop_duplicates(
    ["company_id", "ip_address", "cve_id"]
))

output = PROCESSED / "company_comparison.csv"
result.to_csv(output, index=False, encoding="utf-8-sig")

print("Company comparison dataset created.")
print("Output:", output)
print("Company rows:", len(result))
print("Large companies:", (result["size_category"] == "Large").sum())
print("Mid-sized companies:", (result["size_category"] == "Mid-sized").sum())
print("Companies with DNS observations:", (result["dns_observation_rows"] > 0).sum())
print("Companies with Shodan CVE observations:", (result["company_unique_cves"] > 0).sum())
print("Total company-IP-CVE observations:", result["company_ip_cve_observations"].sum())
print("Total correlation observations:", result["correlation_ip_cve_observations"].sum())
print("C020 domain limitation:", result.loc[
    result["company_id"] == "C020", "domain_relationship"
].iloc[0])
