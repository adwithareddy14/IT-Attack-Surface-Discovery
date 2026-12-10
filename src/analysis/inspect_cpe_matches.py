
import json
import pandas as pd
from collections import defaultdict

shodan = pd.read_csv(
    "data/processed/shodan_cve_inventory.csv",
    dtype=str
).fillna("")

nvd = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("")

# Extract observed vendor/product pairs from Shodan CPEs
observed = defaultdict(set)

for cell in shodan["cpe_observations"]:
    for cpe in cell.split(";"):
        parts = cpe.strip().split(":")
        if len(parts) >= 4:
            observed[(parts[2].lower(), parts[3].lower())].add(
                parts[4].lower() if len(parts) > 4 else ""
            )

# Extract all NVD CPE criteria recursively
matches = defaultdict(list)

def walk_nodes(data, cve_id):
    if isinstance(data, dict):
        criteria = data.get("criteria")

        if criteria:
            parts = criteria.split(":")
            if len(parts) >= 6:
                key = (parts[3].lower(), parts[4].lower())

                if key in observed:
                    matches[key].append({
                        "cve_id": cve_id,
                        "criteria": criteria,
                        "vulnerable": data.get("vulnerable"),
                        "start_including": data.get(
                            "versionStartIncluding", ""
                        ),
                        "start_excluding": data.get(
                            "versionStartExcluding", ""
                        ),
                        "end_including": data.get(
                            "versionEndIncluding", ""
                        ),
                        "end_excluding": data.get(
                            "versionEndExcluding", ""
                        )
                    })

        for value in data.values():
            if isinstance(value, (dict, list)):
                walk_nodes(value, cve_id)

    elif isinstance(data, list):
        for value in data:
            walk_nodes(value, cve_id)


for _, row in nvd.iterrows():
    try:
        configurations = json.loads(row["configurations_json"])
        walk_nodes(configurations, row["cve_id"])
    except (ValueError, TypeError):
        continue

print("OBSERVED SHODAN PRODUCTS:", len(observed))
print("PRODUCTS WITH NVD CRITERIA:", len(matches))

for key in sorted(observed):
    vendor, product = key
    versions = ", ".join(sorted(observed[key]))
    records = matches.get(key, [])

    print("\n" + "=" * 65)
    print(f"PRODUCT: {vendor}:{product}")
    print(f"OBSERVED VERSIONS: {versions}")
    print(f"NVD CRITERIA COUNT: {len(records)}")

    for record in records[:10]:
        print(
            record["cve_id"],
            "|", record["criteria"],
            "| vulnerable:", record["vulnerable"],
            "| start:", record["start_including"],
            "| end:", record["end_including"]
        )

    if len(records) > 10:
        print("Additional criteria:", len(records) - 10)
