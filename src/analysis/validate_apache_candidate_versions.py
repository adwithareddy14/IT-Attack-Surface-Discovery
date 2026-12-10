import json
from pathlib import Path

import pandas as pd
from src.correlation.ip_cve_correlation import check_version


CORRELATION_FILE = Path("data/processed/ip_cve_correlation.csv")
NVD_FILE = Path("data/processed/nvd_cve_details.csv")
OUTPUT_FILE = Path("data/processed/apache_candidate_version_validation.csv")

OBSERVED_VERSION = "2.4.6"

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


def collect_apache_criteria(node, collected):
    for item in node.get("cpeMatch", []):
        criterion = item.get("criteria", "")

        if (
            item.get("vulnerable") is True
            and "apache:http_server" in criterion
        ):
            collected.append(item)

    for child in node.get("children", []):
        collect_apache_criteria(child, collected)


for cve_id in candidates["cve_id"].unique():
    record = nvd_lookup.get(cve_id)

    if not record:
        results.append({
            "cve_id": cve_id,
            "result": "NVD_RECORD_NOT_FOUND",
        })
        continue

    try:
        configurations = json.loads(record["configurations_json"])
    except (json.JSONDecodeError, TypeError):
        results.append({
            "cve_id": cve_id,
            "result": "INVALID_CONFIGURATION_JSON",
        })
        continue

    criteria_list = []

    for configuration in configurations:
        for node in configuration.get("nodes", []):
            collect_apache_criteria(node, criteria_list)

    criterion_results = []

    for item in criteria_list:
        parts = item.get("criteria", "").split(":")
        criterion_version = parts[5] if len(parts) > 5 else ""

        result = check_version(
            OBSERVED_VERSION,
            {"version": criterion_version},
            item,
        )

        criterion_results.append(result)

        results.append({
            "cve_id": cve_id,
            "criterion": item.get("criteria", ""),
            "version_start_including": item.get("versionStartIncluding", ""),
            "version_start_excluding": item.get("versionStartExcluding", ""),
            "version_end_including": item.get("versionEndIncluding", ""),
            "version_end_excluding": item.get("versionEndExcluding", ""),
            "observed_version": OBSERVED_VERSION,
            "version_result": result,
        })

    if "MATCH" in criterion_results:
        overall = "AT_LEAST_ONE_APACHE_RANGE_MATCHES"
    elif "MANUAL_REVIEW" in criterion_results or "UNKNOWN" in criterion_results:
        overall = "VERSION_REVIEW_REQUIRED"
    elif criterion_results:
        overall = "NO_APACHE_RANGE_MATCHES"
    else:
        overall = "NO_APACHE_CRITERION_FOUND"

    print(cve_id, "->", overall)


audit = pd.DataFrame(results)
audit.to_csv(OUTPUT_FILE, index=False)

print("\nCRITERION-LEVEL RESULTS:")
if not audit.empty and "version_result" in audit.columns:
    print(audit["version_result"].value_counts(dropna=False).to_string())

print("\nCVE-LEVEL SUMMARY:")
print("Candidate CVEs:", candidates["cve_id"].nunique())
print("Saved:", OUTPUT_FILE)