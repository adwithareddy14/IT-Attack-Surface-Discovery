
from pathlib import Path

import pandas as pd


BASE = Path("data/processed")

COMPONENT_FILE = BASE / "apache_component_review.csv"
VERSION_FILE = BASE / "apache_candidate_version_validation.csv"
VENDOR_FILE = BASE / "apache_vendor_advisory_crosscheck.csv"

OUTPUT_FILE = BASE / "apache_evidence_review.csv"

OBSERVED_VERSION = "2.4.6"


def load_csv(path):
    if not path.exists():
        raise FileNotFoundError(path)

    return pd.read_csv(
        path,
        dtype=str,
        keep_default_na=False,
    )


components = load_csv(COMPONENT_FILE)
versions = load_csv(VERSION_FILE)
vendors = load_csv(VENDOR_FILE)

# Aggregate criterion-level version results by CVE.
version_summary = []

for cve_id, group in versions.groupby("cve_id"):

    results = group["version_result"].tolist()

    if "MATCH" in results:
        overall = "AT_LEAST_ONE_RANGE_MATCHES"
    elif "MANUAL_REVIEW" in results or "UNKNOWN" in results:
        overall = "VERSION_REVIEW_REQUIRED"
    elif results and all(r == "NO_MATCH" for r in results):
        overall = "NO_APACHE_RANGE_MATCH"
    else:
        overall = "NO_APACHE_CRITERION_FOUND"

    version_summary.append({
        "cve_id": cve_id,
        "nvd_version_result": overall,
        "nvd_matching_criteria_count": results.count("MATCH"),
        "nvd_nonmatching_criteria_count": results.count("NO_MATCH"),
        "nvd_review_criteria_count": (
            results.count("MANUAL_REVIEW")
            + results.count("UNKNOWN")
        ),
    })

version_summary = pd.DataFrame(version_summary)

# Keep the original component-review records as the candidate base.
review = components.merge(
    version_summary,
    on="cve_id",
    how="left",
)

review = review.merge(
    vendors,
    on="cve_id",
    how="left",
)

review = review.fillna("")

# Assign conservative evidence-review statuses.
def classify(row):

    cve_id = row["cve_id"]
    severity = row["official_severity"]
    vendor_status = row["official_status"]
    version_result = row["nvd_version_result"]

    if severity.upper() == "N/A":
        return "EXCLUDE_FROM_APACHE_HTTP_SERVER_VULNERABILITY_COUNT"

    if cve_id == "CVE-2016-8612":
        return "MANUAL_REVIEW_VENDOR_ADVISORY_NOT_LISTED"

    if cve_id == "CVE-2026-56449":
        return "NO_VENDOR_VERSION_MATCH_OBSERVED_2.4.6"

    if vendor_status == "NOT_FOUND_ON_APACHE_2_4_PAGE":
        return "MANUAL_REVIEW_VENDOR_ADVISORY_NOT_LISTED"

    if version_result != "AT_LEAST_ONE_RANGE_MATCHES":
        return "MANUAL_REVIEW_VERSION_RESULT"

    return "MANUAL_REVIEW_COMPONENT_APPLICABILITY"


review["evidence_review_status"] = review.apply(
    classify,
    axis=1,
)

review["observed_version"] = OBSERVED_VERSION

review["interpretation_limit"] = (
    "NVD range compatibility and vendor listing do not prove "
    "component installation, enablement, or vulnerability."
)

columns = [
    "cve_id",
    "observed_version",
    "nvd_version_result",
    "nvd_matching_criteria_count",
    "nvd_nonmatching_criteria_count",
    "nvd_review_criteria_count",
    "official_status",
    "official_severity",
    "official_affected_text",
    "official_heading",
    "apache_modules_mentioned",
    "feature_keywords",
    "component_review_status",
    "evidence_review_status",
    "interpretation_limit",
    "description",
    "source_url",
]

review = review[
    [column for column in columns if column in review.columns]
]

review = review.sort_values("cve_id")

review.to_csv(OUTPUT_FILE, index=False)

print("\nAPACHE EVIDENCE REVIEW SUMMARY")
print("Total CVEs:", review["cve_id"].nunique())

print("\nEvidence review statuses:")
print(
    review["evidence_review_status"]
    .value_counts(dropna=False)
    .to_string()
)

print("\nNVD version results:")
print(
    review["nvd_version_result"]
    .value_counts(dropna=False)
    .to_string()
)

print("\nImportant CVEs:")
print(
    review[
        review["cve_id"].isin([
            "CVE-2016-5387",
            "CVE-2016-8612",
            "CVE-2026-56449",
        ])
    ][
        [
            "cve_id",
            "nvd_version_result",
            "official_severity",
            "evidence_review_status",
        ]
    ].to_string(index=False)
)

print("\nSaved:", OUTPUT_FILE)
