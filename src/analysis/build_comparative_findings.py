
import pandas as pd
from pathlib import Path

INPUT = Path("data/processed/company_comparison.csv")
OUTPUT = Path("data/processed/comparative_findings.csv")

df = pd.read_csv(INPUT)

required = [
    "company_id",
    "size_category",
    "combined_unique_dns_names",
    "asn_unique_ips",
    "shodan_success_ips",
    "shodan_no_data_ips",
    "shodan_cve_bearing_ips",
    "company_ip_cve_observations",
    "configuration_match_candidates",
    "manual_review_observations",
    "no_match_observations",
    "configuration_not_satisfied",
]

missing = [col for col in required if col not in df.columns]
if missing:
    raise ValueError(f"Missing required columns: {missing}")

numeric_columns = [c for c in required if c not in
                   ["company_id", "size_category"]]

for col in numeric_columns:
    df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

rows = []

for category, group in df.groupby("size_category"):
    successful = group["shodan_success_ips"].sum()
    no_data = group["shodan_no_data_ips"].sum()
    cve_ips = group["shodan_cve_bearing_ips"].sum()
    cve_observations = group["company_ip_cve_observations"].sum()

    rows.append({
        "size_category": category,
        "company_count": group["company_id"].nunique(),
        "dns_names": group["combined_unique_dns_names"].sum(),
        "company_global_ip_associations": group["asn_unique_ips"].sum(),
        "shodan_successful_ip_associations": successful,
        "shodan_no_data_ip_associations": no_data,
        "cve_bearing_ip_associations": cve_ips,
        "ip_cve_observations": cve_observations,
        "unique_company_cve_total": group["company_unique_cves"].sum(),
        "configuration_match_candidates": group[
            "configuration_match_candidates"
        ].sum(),
        "manual_review_observations": group[
            "manual_review_observations"
        ].sum(),
        "no_match_observations": group["no_match_observations"].sum(),
        "configuration_not_satisfied": group[
            "configuration_not_satisfied"
        ].sum(),
        "cve_bearing_ip_percent": (
            cve_ips / successful * 100 if successful else 0
        ),
        "shodan_no_data_percent": (
            no_data / (successful + no_data) * 100
            if successful + no_data else 0
        ),
        "candidate_share_percent": (
            group["configuration_match_candidates"].sum()
            / cve_observations * 100 if cve_observations else 0
        ),
    })

result = pd.DataFrame(rows)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("Comparative findings dataset created.")
print("Output:", OUTPUT.resolve())
print("Groups:", len(result))
print()
print(result.round(2).to_string(index=False))
