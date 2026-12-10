import pandas as pd
import json
import collections

df = pd.read_csv(
    "data/processed/nvd_cve_details.csv",
    dtype=str
).fillna("")

operators = collections.Counter()
negations = collections.Counter()
root_operators = collections.Counter()
total_nodes = 0

for _, row in df.iterrows():
    try:
        configurations = json.loads(row["configurations_json"])
    except (json.JSONDecodeError, TypeError):
        continue

    for config in configurations:
        root_operators[config.get("operator", "MISSING")] += 1

        stack = [config]

        while stack:
            node = stack.pop()

            if not isinstance(node, dict):
                continue

            if "operator" in node:
                operators[node["operator"]] += 1
                total_nodes += 1

            if "negate" in node:
                negations[str(node["negate"])] += 1

            stack.extend(node.get("nodes", []))

print("Configuration node operators:", dict(operators))
print("Negation values:", dict(negations))
print("Top-level operators:", dict(root_operators))
print("Total nodes:", total_nodes)