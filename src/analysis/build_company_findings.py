
import pandas as pd
from pathlib import Path

INPUT = Path("data/processed/company_comparison.csv")
OUTPUT = Path("data/processed/company_findings.csv")

df = pd.read_csv(INPUT)

required = [
    "company_id",
    "current_legal_name",
    "size_category",
    "combined_unique_dns_names",
    "asn_unique_ips",
    "shodan_success_ips",
    "shodan_no_data_ips",
    "shodan_cve_bearing_ips",
    "company_ip_cve_observations",
    "company_unique_cves",
    "configuration_match_candidates",
    "manual_review_observations",
    "no_match_observations",
    "configuration_not_satisfied",
]

missing = [col for col in required if col not in df.columns]
if missing:
    raise ValueError(f"Missing required columns: {missing}")

for col in required[3:]:
    df[col] = pd.to_numeric(df[col], errors="coerce")

if df[required[3:]].isna().any().any():
    raise ValueError("Missing or non-numeric values in metric columns")

df["cve_bearing_ip_percent"] = (
    df["shodan_cve_bearing_ips"]
    .div(df["shodan_success_ips"].replace(0, pd.NA))
    .mul(100)
)

df["shodan_no_data_percent"] = (
    df["shodan_no_data_ips"]
    .div(
        (df["shodan_success_ips"] + df["shodan_no_data_ips"])
        .replace(0, pd.NA)
    )
    .mul(100)
)

df["cve_observations_per_100_successful_ips"] = (
    df["company_ip_cve_observations"]
    .div(df["shodan_success_ips"].replace(0, pd.NA))
    .mul(100)
)

df["candidate_share_percent"] = (
    df["configuration_match_candidates"]
    .div(df["company_ip_cve_observations"].replace(0, pd.NA))
    .mul(100)
)

df["cve_observation_status"] = df[
    "company_ip_cve_observations"
].apply(
    lambda value: "CVE observations present"
    if value > 0 else "No CVE observations returned"
)

df["shodan_coverage_status"] = df.apply(
    lambda row: (
        "No successful Shodan results"
        if row["shodan_success_ips"] == 0
        else "Partial or complete indexed response"
    ),
    axis=1,
)

columns = required + [
    "cve_bearing_ip_percent",
    "shodan_no_data_percent",
    "cve_observations_per_100_successful_ips",
    "candidate_share_percent",
    "cve_observation_status",
    "shodan_coverage_status",
]

result = df[columns].copy()

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("Company-level findings dataset created.")
print("Output:", OUTPUT.resolve())
print("Companies:", len(result))
print("Companies with CVE observations:",
      (result["company_ip_cve_observations"] > 0).sum())
print("Companies without CVE observations:",
      (result["company_ip_cve_observations"] == 0).sum())
print()
print(
    result[
        [
            "company_id",
            "current_legal_name",
            "size_category",
            "cve_bearing_ip_percent",
            "cve_observations_per_100_successful_ips",
            "candidate_share_percent",
        ]
    ].round(2).to_string(index=False)
)
