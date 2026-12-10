import pandas as pd
import json
import collections

df = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("")

counts = collections.Counter()
examples = []

for _, row in df.iterrows():
    try:
        configurations = json.loads(row["configurations_json"])
    except (json.JSONDecodeError, TypeError):
        continue

    for config in configurations:
        stack = [config]

        while stack:
            node = stack.pop()

            if not isinstance(node, dict):
                continue

            has_nodes = "nodes" in node
            has_cpe = "cpeMatch" in node

            if has_nodes and has_cpe:
                counts["both"] += 1
                examples.append(
                    (row["cve_id"], list(node.keys()))
                )
            elif has_nodes:
                counts["nodes_only"] += 1
            elif has_cpe:
                counts["cpeMatch_only"] += 1

            stack.extend(node.get("nodes", []))

print("Node structure counts:", dict(counts))
print("\nFirst examples containing both:")
for example in examples[:10]:
    print(example)