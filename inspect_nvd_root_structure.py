import json
import pandas as pd

FILE = "data/processed/nvd_cve_details.csv"

df = pd.read_csv(FILE, dtype=str).fillna("")

counts = {}
examples = []
parse_errors = 0

for _, row in df.iterrows():
    try:
        configs = json.loads(row["configurations_json"])
    except (KeyError, json.JSONDecodeError, TypeError):
        parse_errors += 1
        continue

    for index, config in enumerate(configs):
        nodes = config.get("nodes", [])
        key = (len(nodes), config.get("operator", "MISSING"))

        counts[key] = counts.get(key, 0) + 1

        if len(nodes) > 1 and len(examples) < 10:
            examples.append(
                (row["cve_id"], index, len(nodes),
                 config.get("operator", "MISSING"))
            )

print("ROOT CONFIGURATION STRUCTURE:")
for key, count in sorted(counts.items()):
    print(key, "=>", count)

print("\nEXAMPLES WITH MULTIPLE ROOT NODES:")
for example in examples:
    print(example)

print("\nJSON PARSE ERRORS:", parse_errors)