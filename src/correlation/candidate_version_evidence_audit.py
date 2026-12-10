
import json
from pathlib import Path

import pandas as pd

from src.correlation.ip_cve_correlation import (
    split_cpes,
    parse_cpe,
    same_product,
    check_version,
)

ROOT = Path(__file__).resolve().parents[2]

CORRELATION_FILE = ROOT / "data/processed/ip_cve_correlation.csv"
NVD_FILE = ROOT / "data/processed/nvd_cve_details.csv"
OUTPUT_FILE = ROOT / "data/processed/candidate_version_evidence_audit.csv"


def collect_criteria(node, inherited_negation=False):
    """Recursively collect NVD criteria with negation context."""

    if not isinstance(node, dict):
        return []

    negated = inherited_negation ^ (node.get("negate") is True)
    results = []

    for item in node.get("cpeMatch", []):
        results.append({
            "item": item,
            "negated_context": negated,
        })

    for child in node.get("nodes", []):
        results.extend(
            collect_criteria(child, negated)
        )

    return results


def get_version_evidence(item):
    criterion = parse_cpe(item.get("criteria", ""))

    if not criterion:
        return "CRITERION_PARSE_FAILED"

    version = criterion.get("version", "").strip()

    boundaries = [
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    ]

    has_boundaries = any(
        item.get(field, "") for field in boundaries
    )

    if version not in ("", "*", "-"):
        return "EXACT_VERSION"

    if has_boundaries:
        return "EXPLICIT_VERSION_RANGE"

    return "NO_EXPLICIT_VERSION_EVIDENCE"


def main():
    print("Loading correlation and NVD datasets...")

    correlation = pd.read_csv(
        CORRELATION_FILE, dtype=str
    ).fillna("")

    nvd = pd.read_csv(
        NVD_FILE, dtype=str
    ).fillna("")

    candidates = correlation[
        correlation["evidence_status"] == "CONFIGURATION_MATCH_CANDIDATE"
    ].copy()

    nvd_lookup = {
        row["cve_id"]: row
        for _, row in nvd.iterrows()
    }

    audit_rows = []

    for _, candidate in candidates.iterrows():

        cve_id = candidate["cve_id"]
        nvd_row = nvd_lookup.get(cve_id)

        observed_cpes = split_cpes(
            candidate["observed_cpes"]
        )

        matched_strings = sorted(set(
            value.strip()
            for value in candidate[
                "matched_vulnerable_criteria"
            ].split(" ; ")
            if value.strip()
        ))

        if nvd_row is None:
            audit_rows.append({
                "company_names": candidate["company_names"],
                "ip_address": candidate["ip_address"],
                "cve_id": cve_id,
                "criterion": "",
                "audit_status": "NVD_RECORD_MISSING",
            })
            continue

        try:
            configurations = json.loads(
                nvd_row["configurations_json"]
            )
        except (ValueError, TypeError):
            configurations = []

        nvd_criteria = []

        for config in configurations:
            nvd_criteria.extend(
                collect_criteria(config)
            )

        for matched_string in matched_strings:

            matching_items = [
                entry for entry in nvd_criteria
                if entry["item"].get("criteria", "") == matched_string
            ]

            if not matching_items:
                audit_rows.append({
                    "company_names": candidate["company_names"],
                    "ip_address": candidate["ip_address"],
                    "cve_id": cve_id,
                    "criterion": matched_string,
                    "audit_status": "CRITERION_NOT_FOUND_IN_NVD",
                })
                continue

            # Evaluate all NVD entries for this criterion together.
            # Different entries may represent different version ranges.

            criterion_results = []

            for entry in matching_items:
                item = entry["item"]
                negated = entry["negated_context"]
                vulnerable = item.get("vulnerable")
                criterion = parse_cpe(
                    item.get("criteria", "")
                )

                product_matches = []
                version_matches = []

                if criterion:
                    for observed in observed_cpes:
                        if not same_product(observed, criterion):
                            continue

                        product_matches.append(
                            observed["raw_cpe"]
                        )

                        version_status = check_version(
                            observed["version"],
                            criterion,
                            item,
                        )

                        if version_status == "MATCH":
                            version_matches.append(
                                observed["raw_cpe"]
                            )

                criterion_results.append({
                    "item": item,
                    "negated": negated,
                    "vulnerable": vulnerable,
                    "product_matches": product_matches,
                    "version_matches": version_matches,
                    "evidence_type": get_version_evidence(item),
                })

            # Only non-negated vulnerable entries count as
            # vulnerable version evidence.

            applicable = [
                result for result in criterion_results
                if result["vulnerable"] is True
                and not result["negated"]
            ]

            all_product_matches = sorted({
                cpe
                for result in applicable
                for cpe in result["product_matches"]
            })

            all_version_matches = sorted({
                cpe
                for result in applicable
                for cpe in result["version_matches"]
            })

            matched_types = {
                result["evidence_type"]
                for result in applicable
                if result["version_matches"]
            }

            if not applicable:
                audit_status = "NO_APPLICABLE_VULNERABLE_CRITERION"

            elif all_version_matches:
                if (
                    "EXACT_VERSION" in matched_types
                    and "EXPLICIT_VERSION_RANGE" in matched_types
                ):
                    audit_status = "EXACT_AND_RANGE_VERSION_MATCH"

                elif "EXACT_VERSION" in matched_types:
                    audit_status = "EXACT_VERSION_MATCH"

                else:
                    audit_status = "VERSION_RANGE_MATCH"

            elif all_product_matches:
                audit_status = "VERSION_NOT_CONFIRMED"

            else:
                audit_status = "NO_OBSERVED_PRODUCT_MATCH"

            audit_rows.append({
                "company_names": candidate["company_names"],
                "ip_address": candidate["ip_address"],
                "cve_id": cve_id,
                "correlation_configuration_state":
                    candidate["configuration_state"],
                "criterion": matched_string,
                "nvd_entry_count": len(matching_items),
                "applicable_vulnerable_entry_count": len(applicable),
                "observed_product_cpes": " ; ".join(
                    all_product_matches
                ),
                "version_matched_cpes": " ; ".join(
                    all_version_matches
                ),
                "version_evidence_type": " ; ".join(
                    sorted(matched_types)
                ),
                "audit_status": audit_status,
            })

    audit = pd.DataFrame(audit_rows)

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    audit.to_csv(
        OUTPUT_FILE,
        index=False,
        encoding="utf-8-sig"
    )

    print("\nCandidate audit completed.")
    print("Candidate IP-CVE rows:", len(candidates))
    print("Audit rows:", len(audit))
    print("Unique CVEs:", candidates["cve_id"].nunique())

    print("\nAudit status counts:")
    print(
        audit["audit_status"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nVersion evidence counts:")
    if "version_evidence_type" in audit.columns:
        print(
            audit["version_evidence_type"]
            .value_counts(dropna=False)
            .to_string()
        )

    print("\nOutput:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
