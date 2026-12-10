import pandas as pd

FILE = "data/processed/ip_cve_correlation.csv"

df = pd.read_csv(FILE, dtype=str).fillna("")

matched = df[
    df["matched_environment_criteria"].str.strip() != ""
]

print("TOTAL ENVIRONMENT MATCH RECORDS:", len(matched))

for _, row in matched.iterrows():
    print("\n" + "=" * 70)
    print("CVE:", row["cve_id"])
    print("IP:", row["ip_address"])
    print("STATUS:", row["evidence_status"])
    print("CONFIGURATION STATE:", row["configuration_state"])
    print("VULNERABLE MATCHES:", row["matched_vulnerable_criteria"])
    print("ENVIRONMENT MATCHES:", row["matched_environment_criteria"])

    print("\nCONFIGURATION EVALUATION:")
    print(row["configuration_evaluation"])