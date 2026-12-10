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
    (correlation["evidence_status"] == "NEEDS_MANUAL_REVIEW")
    & correlation["uncertain_criteria"].str.contains(
        "openssl:openssl", regex=False
    )
]

print("OpenSSL manual-review rows:", len(manual))
print("Unique IP-CVE pairs:", manual[["ip_address", "cve_id"]].drop_duplicates().shape[0])
print("Unique CVEs:", manual["cve_id"].nunique())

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

    if cve not in nvd.index:
        print("NVD RECORD MISSING")
        continue

    config = json.loads(nvd.loc[cve, "configurations_json"])

    if not config:
        print("NO NVD CONFIGURATION")
        continue

    for configuration in config:
        walk(configuration)