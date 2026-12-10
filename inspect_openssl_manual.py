import json
import pandas as pd

correlation = pd.read_csv(
    "data/processed/ip_cve_correlation.csv",
    dtype=str
).fillna("")

nvd = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("").set_index("cve_id")

manual = correlation[
    (correlation["ip_address"] == "13.205.196.74")
    & (correlation["evidence_status"] == "NEEDS_MANUAL_REVIEW")
    & correlation["uncertain_criteria"].str.contains(
        "openssl:openssl", regex=False
    )
]

seen = set()

def walk(node):
    if not isinstance(node, dict):
        return

    for item in node.get("cpeMatch", []):
        if "openssl:openssl" in item.get("criteria", ""):
            fields = [
                "criteria",
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
                "vulnerable",
            ]
            print({key: item.get(key) for key in fields})

    for child in node.get("nodes", []):
        walk(child)

for _, row in manual.iterrows():
    cve = row["cve_id"]

    if cve in seen:
        continue

    seen.add(cve)
    print(f"\n{cve}")

    config = json.loads(nvd.loc[cve, "configurations_json"])

    for configuration in config:
        walk(configuration)