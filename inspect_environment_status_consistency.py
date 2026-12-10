import pandas as pd

FILE = "data/processed/ip_cve_correlation.csv"

df = pd.read_csv(FILE, dtype=str).fillna("")

env = df[df["matched_environment_criteria"].str.strip() != ""]

print("ENVIRONMENT MATCH STATUS CHECK")
print("=" * 60)

print("\nSTATUS COUNTS:")
print(env["evidence_status"].value_counts().to_string())

print("\nCONFIGURATION STATE COUNTS:")
print(env["configuration_state"].value_counts().to_string())

print("\nENVIRONMENT MATCHES WITH CANDIDATE STATUS:")

candidate = env[
    env["evidence_status"] == "CONFIGURATION_MATCH_CANDIDATE"
]

print("COUNT:", len(candidate))

if len(candidate):
    print(candidate[
        [
            "cve_id",
            "ip_address",
            "evidence_status",
            "configuration_state",
            "matched_vulnerable_criteria",
            "matched_environment_criteria",
        ]
    ].to_string(index=False))

print("\nENVIRONMENT MATCHES WITH TRUE CONFIGURATION:")
print(
    env[env["configuration_state"] == "TRUE"][
        ["cve_id", "evidence_status", "configuration_state"]
    ].to_string(index=False)
)