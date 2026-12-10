import re
from pathlib import Path

import pandas as pd


AUDIT_FILE = Path(
    "data/processed/apache_candidate_version_validation.csv"
)

NVD_FILE = Path(
    "data/processed/nvd_cve_details.csv"
)

OUTPUT_FILE = Path(
    "data/processed/apache_component_review.csv"
)


audit = pd.read_csv(AUDIT_FILE, dtype=str).fillna("")
nvd = pd.read_csv(NVD_FILE, dtype=str).fillna("")


required_audit_columns = {
    "cve_id",
    "criterion",
    "version_result",
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
    "observed_version",
}

missing = required_audit_columns - set(audit.columns)

if missing:
    raise ValueError(
        f"Missing columns in audit file: {sorted(missing)}"
    )

if "cve_id" not in nvd.columns or "description" not in nvd.columns:
    raise ValueError("Required NVD columns are missing.")


def format_ranges(rows):
    formatted = []

    for _, row in rows.iterrows():
        parts = [row["criterion"]]

        bounds = [
            ("start_including", "version_start_including"),
            ("start_excluding", "version_start_excluding"),
            ("end_including", "version_end_including"),
            ("end_excluding", "version_end_excluding"),
        ]

        for label, column in bounds:
            value = row[column]

            if value:
                parts.append(f"{label}={value}")

        formatted.append(" | ".join(parts))

    return " || ".join(formatted)


def find_component_hints(description):
    description = description.lower()

    modules = sorted(
        set(re.findall(r"\bmod_[a-z0-9_]+\b", description))
    )

    feature_terms = [
        "proxy",
        "request smuggling",
        "http/2",
        "http2",
        "ssl",
        "tls",
        "cgi",
        "authentication",
        "authorization",
        "rewrite",
        "path traversal",
        "directory traversal",
        "buffer overflow",
        "denial of service",
        "memory corruption",
        "xml",
        "header",
        "cookie",
        "multipart",
    ]

    features = [
        term
        for term in feature_terms
        if term in description
    ]

    return (
        ";".join(modules) if modules else "NO_MODULE_NAME_FOUND",
        ";".join(features) if features else "NO_FEATURE_KEYWORD_FOUND",
    )


records = []

for cve_id, group in audit.groupby("cve_id", sort=False):

    matched = group[group["version_result"] == "MATCH"]

    nonmatching = group[
        group["version_result"] == "NO_MATCH"
    ]

    if matched.empty:
        continue

    records.append({
        "cve_id": cve_id,
        "observed_version": group["observed_version"].iloc[0],
        "matched_apache_criteria_count": len(matched),
        "nonmatching_apache_criteria_count": len(nonmatching),
        "matched_apache_ranges": format_ranges(matched),
        "nonmatching_apache_ranges": format_ranges(nonmatching),
        "version_validation": "AT_LEAST_ONE_RANGE_MATCHES",
    })


review = pd.DataFrame(records)

nvd_columns = [
    column
    for column in [
        "cve_id",
        "description",
        "weaknesses",
        "published",
        "last_modified",
        "cvss_score",
        "severity",
        "source_url",
        "references_json",
    ]
    if column in nvd.columns
]

review = review.merge(
    nvd[nvd_columns],
    on="cve_id",
    how="left",
    validate="one_to_one",
)

hints = review["description"].fillna("").apply(
    find_component_hints
)

review["apache_modules_mentioned"] = hints.apply(
    lambda item: item[0]
)

review["feature_keywords"] = hints.apply(
    lambda item: item[1]
)

review["component_review_status"] = (
    "MANUAL_REVIEW_REQUIRED"
)

review["limitation"] = (
    "Description keywords are leads only. "
    "They do not prove that the affected component is enabled "
    "or applicable on the observed server."
)

review.to_csv(OUTPUT_FILE, index=False)

print("APACHE COMPONENT REVIEW CREATED")
print("CVEs included:", len(review))
print(
    "CVEs with module names in descriptions:",
    (
        review["apache_modules_mentioned"]
        != "NO_MODULE_NAME_FOUND"
    ).sum(),
)
print(
    "CVEs without module names in descriptions:",
    (
        review["apache_modules_mentioned"]
        == "NO_MODULE_NAME_FOUND"
    ).sum(),
)

print("\nSAMPLE REVIEW:")
print(
    review[
        [
            "cve_id",
            "apache_modules_mentioned",
            "feature_keywords",
        ]
    ].head(15).to_string(index=False)
)

print("\nSaved:", OUTPUT_FILE)