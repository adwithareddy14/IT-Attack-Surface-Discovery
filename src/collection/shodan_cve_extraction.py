
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone

INPUT = Path("data/raw/shodan_internetdb_observations.csv")
OUTPUT = Path("data/processed/shodan_cve_inventory.csv")

df = pd.read_csv(INPUT, dtype=str).fillna("")

records = []

for _, row in df.iterrows():
    cve_values = row["cves"].split(";")

    for cve in cve_values:
        cve = cve.strip().upper()

        if not cve:
            continue

        records.append({
            "ip_address": row["ip_address"],
            "company_ids": row["company_ids"],
            "company_names": row["company_names"],
            "cpe_observations": row["cpes"],
            "hostnames": row["hostnames"],
            "cve_id": cve,
            "source_name": "Shodan InternetDB",
            "source_url": row["source_url"],
            "observed_at_utc": row["observed_at_utc"],
            "extracted_at_utc": datetime.now(timezone.utc).isoformat()
        })

result = pd.DataFrame(records)

if not result.empty:
    result = result.drop_duplicates(
        subset=["ip_address", "cve_id"]
    )

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT, index=False)

print("CVE extraction completed")
print("Total CVE-IP records:", len(result))
print("Unique CVE IDs:", result["cve_id"].nunique() if not result.empty else 0)
print("Unique IPs:", result["ip_address"].nunique() if not result.empty else 0)
print("Output:", OUTPUT)
print("\nCompany-wise CVE record counts:")
if not result.empty:
    print(result.groupby("company_names")["cve_id"].count().to_string())
