import json
import pandas as pd

df = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("")

negated_nodes = []
negated_criteria = []

def walk(node, cve_id, depth=0):
    if node.get("negate") is True:
        negated_nodes.append(
            (cve_id, depth, node.get("operator", "MISSING"))
        )

    for item in node.get("cpeMatch", []):
        if node.get("negate") is True:
            negated_criteria.append(
                (cve_id, item.get("criteria", ""))
            )

    for child in node.get("nodes", []):
        walk(child, cve_id, depth + 1)

for _, row in df.iterrows():
    try:
        configs = json.loads(row["configurations_json"])
    except (ValueError, TypeError):
        continue

    for config in configs:
        for node in config.get("nodes", []):
            walk(node, row["cve_id"])

print("NEGATED NODES:", len(negated_nodes))
print("NEGATED CRITERIA:", len(negated_criteria))

print("\nNEGATED NODE EXAMPLES:")
for item in negated_nodes[:15]:
    print(item)

print("\nNEGATED CRITERIA EXAMPLES:")
for item in negated_criteria[:15]:
    print(item)