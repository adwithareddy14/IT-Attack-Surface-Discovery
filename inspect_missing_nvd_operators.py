import pandas as pd
import json
import collections

df = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("")

missing = []

for _, row in df.iterrows():
    try:
        configs = json.loads(row["configurations_json"])
    except (json.JSONDecodeError, TypeError):
        continue

    for index, config in enumerate(configs):
        if "operator" not in config:
            missing.append({
                "cve_id": row["cve_id"],
                "index": index,
                "keys": list(config.keys()),
                "node_count": len(config.get("nodes", [])),
                "cpe_count": len(config.get("cpeMatch", []))
            })

print("Configurations without top-level operator:", len(missing))
print("\nFirst 15 examples:")

for item in missing[:15]:
    print(item)

print("\nTop-level structure key combinations:")
counts = collections.Counter(
    tuple(item["keys"]) for item in missing
)
for keys, count in counts.items():
    print(keys, ":", count)