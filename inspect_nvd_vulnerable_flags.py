import json
import pandas as pd

FILE = "data/processed/nvd_cve_details.csv"

df = pd.read_csv(FILE, dtype=str).fillna("")

counts = {
    "true": 0,
    "false": 0,
    "missing": 0,
}

examples = []

def inspect_node(node, cve_id):
    for item in node.get("cpeMatch", []):
        value = item.get("vulnerable")

        if value is None:
            key = "missing"
        else:
            key = str(value).lower()

        counts[key] = counts.get(key, 0) + 1

        if value is False and len(examples) < 10:
            examples.append(
                (cve_id, item.get("criteria", ""))
            )

    for child in node.get("nodes", []):
        inspect_node(child, cve_id)


for _, row in df.iterrows():
    try:
        configurations = json.loads(
            row["configurations_json"]
        )
    except (KeyError, json.JSONDecodeError, TypeError):
        continue

    for config in configurations:
        for node in config.get("nodes", []):
            inspect_node(node, row["cve_id"])


print("VULNERABLE FLAG COUNTS:", counts)

print("\nFALSE EXAMPLES:")
for example in examples:
    print(example)