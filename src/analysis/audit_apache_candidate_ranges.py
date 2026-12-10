import json
from pathlib import Path

import pandas as pd


CORRELATION_FILE = Path("data/processed/ip_cve_correlation.csv")
NVD_FILE = Path("data/processed/nvd_cve_details.csv")
OUTPUT_FILE = Path("data/processed/apache_candidate_nvd_range_audit.csv")

correlation = pd.read_csv(CORRELATION_FILE, dtype=str).fillna("")
nvd = pd.read_csv(NVD_FILE, dtype=str).fillna("")

candidates = correlation[
    (correlation["evidence_status"] == "CONFIGURATION_MATCH_CANDIDATE")
    & (
        correlation["matched_vulnerable_criteria"]
        == "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
    )
]

nvd_lookup = nvd.set_index("cve_id").to_dict("index")

results = []


def inspect_node(node, cve_id):
    for item in node.get("cpeMatch", []):
        criterion = item.get("criteria", "")

        if (
            item.get("vulnerable") is True
            and "apache:http_server" in criterion
        ):
            results.append({
                "cve_id": cve_id,
                "criterion": criterion,
                "versionStartIncluding": item.get("versionStartIncluding", ""),
                "versionStartExcluding": item.get("versionStartExcluding", ""),
                "versionEndIncluding": item.get("versionEndIncluding", ""),
                "versionEndExcluding": item.get("versionEndExcluding", ""),
                "matchCriteriaId": item.get("matchCriteriaId", ""),
            })

    for child in node.get("children", []):
        inspect_node(child, cve_id)


for cve_id in candidates["cve_id"].unique():
    record = nvd_lookup.get(cve_id)

    if not record:
        results.append({
            "cve_id": cve_id,
            "criterion": "NVD_RECORD_NOT_FOUND",
        })
        continue

    try:
        configurations = json.loads(record["configurations_json"])
    except (json.JSONDecodeError, TypeError):
        results.append({
            "cve_id": cve_id,
            "criterion": "INVALID_CONFIGURATION_JSON",
        })
        continue

    for configuration in configurations:
        for node in configuration.get("nodes", []):
            inspect_node(node, cve_id)


audit = pd.DataFrame(results)
audit.to_csv(OUTPUT_FILE, index=False)

print("APACHE CANDIDATE CVEs:", candidates["cve_id"].nunique())
print("APACHE NVD CRITERIA FOUND:", len(audit))
print("\nVERSION CONDITION SUMMARY:")

if not audit.empty:
    has_boundary = audit[
        audit[
            [
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
            ]
        ].ne("").any(axis=1)
    ]

    no_boundary = audit[
        audit[
            [
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
            ]
        ].eq("").all(axis=1)
    ]

    print("With version boundaries:", len(has_boundary))
    print("Without version boundaries:", len(no_boundary))

    print("\nAUDIT DETAILS:")
    print(audit.to_string(index=False))

print("\nSaved:", OUTPUT_FILE)