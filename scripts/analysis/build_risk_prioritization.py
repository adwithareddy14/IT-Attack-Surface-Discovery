
from pathlib import Path
from datetime import datetime, timezone
import json

import pandas as pd


# ==================================================
# CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[2]

DATA = ROOT / "data" / "processed"
DOCS = ROOT / "docs"

CORRELATION_FILE = DATA / "ip_cve_correlation.csv"
KEV_FILE = DATA / "cisa_kev_enrichment.csv"
EPSS_FILE = DATA / "epss_enrichment.csv"
SHARED_IP_FILE = DATA / "shared_ip_inventory.csv"
COHORT_FILE = DATA / "final_cohort.csv"

IP_OUTPUT = DATA / "ip_cve_risk_prioritization.csv"
COMPANY_OUTPUT = DATA / "company_risk_prioritization.csv"
METHOD_FILE = DOCS / "risk_prioritization_methodology.md"

# Operational review threshold, not an official FIRST threshold.
EPSS_HIGH_REVIEW_THRESHOLD = 0.50

CANDIDATE = "CONFIGURATION_MATCH_CANDIDATE"
MANUAL = "NEEDS_MANUAL_REVIEW"

PRIORITY_RANK = {
    "P1_KEV_CANDIDATE": 1,
    "P2_HIGH_EPSS_CANDIDATE": 2,
    "P3_CONFIGURATION_CANDIDATE": 3,
    "P4_MANUAL_REVIEW": 4,
    "P5_NO_CURRENT_CONFIGURATION_MATCH": 5,
    "REVIEW_STATUS_UNRECOGNIZED": 6,
}


# ==================================================
# VALIDATION HELPERS
# ==================================================

def require_columns(df, columns, filename):
    missing = set(columns) - set(df.columns)

    if missing:
        raise ValueError(
            f"{filename} is missing required columns: {sorted(missing)}"
        )


def normalize_cve(series):
    return series.astype(str).str.strip().str.upper()


def parse_bool(value):
    return str(value).strip().lower() in {
        "true", "1", "yes", "y"
    }


def load_csv(path):
    if not path.exists():
        raise FileNotFoundError(f"Required input missing: {path}")

    return pd.read_csv(path, dtype=str).fillna("")


# ==================================================
# PRIORITIZATION RULES
# ==================================================

def assign_priority(row):
    evidence = row["evidence_status"]
    is_kev = row["is_kev"]
    epss = row["epss_score"]

    if evidence == CANDIDATE and is_kev:
        return "P1_KEV_CANDIDATE"

    if (
        evidence == CANDIDATE
        and pd.notna(epss)
        and epss >= EPSS_HIGH_REVIEW_THRESHOLD
    ):
        return "P2_HIGH_EPSS_CANDIDATE"

    if evidence == CANDIDATE:
        return "P3_CONFIGURATION_CANDIDATE"

    if evidence == MANUAL:
        return "P4_MANUAL_REVIEW"

    if evidence in {
        "NO_MATCH",
        "CONFIGURATION_NOT_SATISFIED",
    }:
        return "P5_NO_CURRENT_CONFIGURATION_MATCH"

    return "REVIEW_STATUS_UNRECOGNIZED"


def priority_description(priority):
    descriptions = {
        "P1_KEV_CANDIDATE":
            "Highest review priority: configuration candidate also appears in CISA KEV.",

        "P2_HIGH_EPSS_CANDIDATE":
            "Elevated review priority: configuration candidate with EPSS >= 0.50.",

        "P3_CONFIGURATION_CANDIDATE":
            "Configuration-match candidate requiring further verification.",

        "P4_MANUAL_REVIEW":
            "Insufficient evidence for automated configuration evaluation; manual review needed.",

        "P5_NO_CURRENT_CONFIGURATION_MATCH":
            "No current configuration-match candidate in the correlation result.",

        "REVIEW_STATUS_UNRECOGNIZED":
            "Evidence status requires examination.",
    }

    return descriptions.get(priority, "")


# ==================================================
# LOAD INPUT DATA
# ==================================================

def main():
    print("=" * 65)
    print("COMPANY AND IP-CVE RISK PRIORITIZATION")
    print("=" * 65)

    correlation = load_csv(CORRELATION_FILE)
    kev = load_csv(KEV_FILE)
    epss = load_csv(EPSS_FILE)
    shared = load_csv(SHARED_IP_FILE)
    cohort = load_csv(COHORT_FILE)

    require_columns(
        correlation,
        [
            "ip_address",
            "company_ids",
            "company_names",
            "cve_id",
            "observed_cpes",
            "evidence_status",
            "configuration_state",
            "cvss_score",
            "severity",
        ],
        CORRELATION_FILE.name,
    )

    require_columns(
        kev,
        [
            "cve_id",
            "is_kev",
            "vendor_project",
            "product",
            "date_added",
            "due_date",
            "known_ransomware_campaign_use",
            "catalog_version",
        ],
        KEV_FILE.name,
    )

    require_columns(
        epss,
        [
            "cve_id",
            "epss_score",
            "epss_percentile",
            "epss_status",
        ],
        EPSS_FILE.name,
    )

    require_columns(
        shared,
        [
            "ip_address",
            "associated_company_count",
            "attribution_category",
        ],
        SHARED_IP_FILE.name,
    )

    require_columns(
        cohort,
        [
            "company_id",
            "current_legal_name",
            "official_domain",
            "size_category",
        ],
        COHORT_FILE.name,
    )

    print("Correlation observations:", len(correlation))
    print("KEV records:", len(kev))
    print("EPSS records:", len(epss))
    print("Cohort companies:", len(cohort))


    # ==================================================
    # NORMALIZE AND VALIDATE IDENTIFIERS
    # ==================================================

    for df in [correlation, kev, epss]:
        df["cve_id"] = normalize_cve(df["cve_id"])

    correlation["company_ids"] = (
        correlation["company_ids"].astype(str).str.strip()
    )

    correlation["ip_address"] = (
        correlation["ip_address"].astype(str).str.strip()
    )

    correlation["evidence_status"] = (
        correlation["evidence_status"].astype(str).str.strip().str.upper()
    )

    correlation["severity"] = (
        correlation["severity"].astype(str).str.strip().str.upper()
    )

    cohort["company_id"] = (
        cohort["company_id"].astype(str).str.strip()
    )

    shared["ip_address"] = (
        shared["ip_address"].astype(str).str.strip()
    )

    if correlation["cve_id"].duplicated().all():
        raise ValueError("Unexpected duplicate CVE structure.")

    if correlation.duplicated(["ip_address", "cve_id"]).any():
        raise ValueError("Duplicate IP-CVE observations detected.")

    if kev["cve_id"].duplicated().any():
        raise ValueError("Duplicate CVE records in KEV dataset.")

    if epss["cve_id"].duplicated().any():
        raise ValueError("Duplicate CVE records in EPSS dataset.")

    if shared["ip_address"].duplicated().any():
        raise ValueError("Duplicate IP records in shared IP inventory.")

    if cohort["company_id"].duplicated().any():
        raise ValueError("Duplicate company IDs in final cohort.")

    if correlation["company_ids"].eq("").any():
        raise ValueError("CVE observations contain missing company IDs.")

    # Current dataset has one company association per observation.
    # Stop rather than silently misattribute future multi-company rows.
    if correlation["company_ids"].str.contains(
        r"[;,]", regex=True
    ).any():
        raise ValueError(
            "Multiple company IDs detected in an observation. "
            "Explicit company-association expansion is required."
        )


    # ==================================================
    # NUMERIC AND BOOLEAN CONVERSION
    # ==================================================

    correlation["cvss_score"] = pd.to_numeric(
        correlation["cvss_score"],
        errors="coerce",
    )

    epss["epss_score"] = pd.to_numeric(
        epss["epss_score"],
        errors="coerce",
    )

    epss["epss_percentile"] = pd.to_numeric(
        epss["epss_percentile"],
        errors="coerce",
    )

    kev["is_kev"] = kev["is_kev"].map(parse_bool)

    if not epss["epss_score"].dropna().between(0, 1).all():
        raise ValueError("EPSS scores outside the valid 0-1 range.")

    if not epss["epss_percentile"].dropna().between(0, 1).all():
        raise ValueError("EPSS percentiles outside the valid 0-1 range.")


    # ==================================================
    # JOIN KEV AND EPSS
    # ==================================================

    kev_lookup = kev[
        [
            "cve_id",
            "is_kev",
            "vendor_project",
            "product",
            "date_added",
            "due_date",
            "known_ransomware_campaign_use",
            "catalog_version",
            "catalog_date_released",
            "source_url",
        ]
    ].rename(columns={
        "vendor_project": "kev_vendor_project",
        "product": "kev_product",
        "date_added": "kev_date_added",
        "due_date": "kev_due_date",
        "known_ransomware_campaign_use": "kev_ransomware_campaign_use",
        "catalog_version": "kev_catalog_version",
        "catalog_date_released": "kev_catalog_release_date",
        "source_url": "kev_source_url",
    })

    epss_lookup = epss[
        [
            "cve_id",
            "epss_score",
            "epss_percentile",
            "epss_status",
            "epss_feed_last_modified",
            "epss_retrieved_at_utc",
            "source_url",
        ]
    ].rename(columns={
        "source_url": "epss_source_url",
    })

    result = correlation.merge(
        kev_lookup,
        on="cve_id",
        how="left",
        validate="many_to_one",
    )

    result = result.merge(
        epss_lookup,
        on="cve_id",
        how="left",
        validate="many_to_one",
    )

    result["is_kev"] = result["is_kev"].fillna(False).astype(bool)

    result["epss_status"] = result["epss_status"].fillna(
        "NO_EPSS_RECORD"
    )

    result["kev_status"] = result["is_kev"].map({
        True: "KEV_LISTED",
        False: "NOT_KEV_LISTED",
    })

    result["configuration_match_flag"] = (
        result["evidence_status"] == CANDIDATE
    )

    result["manual_review_flag"] = (
        result["evidence_status"] == MANUAL
    )

    result["kev_configuration_match_flag"] = (
        result["is_kev"] & result["configuration_match_flag"]
    )

    result["kev_without_configuration_candidate_flag"] = (
        result["is_kev"] & ~result["configuration_match_flag"]
    )

    result["epss_high_review_flag"] = (
        result["epss_score"] >= EPSS_HIGH_REVIEW_THRESHOLD
    ).fillna(False)

    result["epss_high_configuration_candidate_flag"] = (
        result["epss_high_review_flag"]
        & result["configuration_match_flag"]
    )

    result["ip_cve_review_priority"] = result.apply(
        assign_priority,
        axis=1,
    )

    result["priority_explanation"] = (
        result["ip_cve_review_priority"].map(priority_description)
    )


    # ==================================================
    # IP ATTRIBUTION CROSS-CHECK
    # ==================================================

    attribution = shared[
        [
            "ip_address",
            "associated_company_count",
            "attribution_category",
        ]
    ].copy()

    attribution["associated_company_count"] = pd.to_numeric(
        attribution["associated_company_count"],
        errors="coerce",
    )

    result = result.merge(
        attribution,
        on="ip_address",
        how="left",
        validate="many_to_one",
    )

    result["ip_attribution_status"] = "UNKNOWN_ATTRIBUTION"

    result.loc[
        result["associated_company_count"] == 1,
        "ip_attribution_status",
    ] = "SINGLE_COMPANY_ASSOCIATED_IP"

    result.loc[
        result["associated_company_count"] > 1,
        "ip_attribution_status",
    ] = "MULTI_COMPANY_SHARED_IP"

    result["company_id"] = result["company_ids"]

    # No vulnerability confirmation is implied by this output.
    result["finding_interpretation"] = (
        "Passive indexed observation; not a confirmed vulnerability."
    )


    # ==================================================
    # SAVE IP-CVE PRIORITIZATION
    # ==================================================

    ip_columns = [
        "company_id",
        "company_names",
        "ip_address",
        "associated_company_count",
        "ip_attribution_status",
        "attribution_category",
        "cve_id",
        "observed_cpes",
        "evidence_status",
        "configuration_state",
        "matched_vulnerable_criteria",
        "matched_environment_criteria",
        "matched_environment_criteria_in_satisfied_configuration",
        "uncertain_criteria",
        "configuration_evaluation",
        "evidence_reason",
        "cvss_score",
        "severity",
        "description",
        "kev_status",
        "is_kev",
        "kev_vendor_project",
        "kev_product",
        "kev_date_added",
        "kev_due_date",
        "kev_ransomware_campaign_use",
        "kev_catalog_version",
        "kev_catalog_release_date",
        "epss_score",
        "epss_percentile",
        "epss_status",
        "epss_feed_last_modified",
        "epss_retrieved_at_utc",
        "configuration_match_flag",
        "manual_review_flag",
        "kev_configuration_match_flag",
        "kev_without_configuration_candidate_flag",
        "epss_high_review_flag",
        "epss_high_configuration_candidate_flag",
        "ip_cve_review_priority",
        "priority_explanation",
        "finding_interpretation",
    ]

    result_columns = [
        column for column in ip_columns
        if column in result.columns
    ]

    ip_output = result[result_columns].copy()

    DATA.mkdir(parents=True, exist_ok=True)

    ip_output.to_csv(
        IP_OUTPUT,
        index=False,
        encoding="utf-8-sig",
    )


    # ==================================================
    # BUILD ALL-35-COMPANY SUMMARY
    # ==================================================

    company = cohort[
        [
            "company_id",
            "current_legal_name",
            "official_domain",
            "size_category",
        ]
    ].copy()

    observations = result.copy()

    observations["company_id"] = observations["company_ids"]

    grouped = observations.groupby("company_id")

    aggregates = grouped.agg(
        ip_cve_observations=("cve_id", "size"),
        unique_cves_observed=("cve_id", "nunique"),
        unique_ips_observed=("ip_address", "nunique"),
        max_observed_cvss=("cvss_score", "max"),
        max_observed_epss=("epss_score", "max"),
    )

    company = company.merge(
        aggregates,
        on="company_id",
        how="left",
        validate="one_to_one",
    )

    # Count observations and unique CVEs for each signal.
    metric_masks = {
        "configuration_match_candidate": (
            observations["evidence_status"] == CANDIDATE
        ),
        "kev_configuration_match": (
            observations["kev_configuration_match_flag"]
        ),
        "high_epss_configuration_candidate": (
            observations["epss_high_configuration_candidate_flag"]
        ),
        "manual_review": (
            observations["evidence_status"] == MANUAL
        ),
        "configuration_not_satisfied": (
            observations["evidence_status"] == "CONFIGURATION_NOT_SATISFIED"
        ),
        "no_match": (
            observations["evidence_status"] == "NO_MATCH"
        ),
        "shared_ip_cve": (
            observations["ip_attribution_status"] == "MULTI_COMPANY_SHARED_IP"
        ),
    }

    for metric_name, mask in metric_masks.items():
        selected = observations.loc[mask]

        counts = (
            selected.groupby("company_id")
            .size()
            .rename(f"{metric_name}_observations")
        )

        unique_cves = (
            selected.groupby("company_id")["cve_id"]
            .nunique()
            .rename(f"{metric_name}_unique_cves")
        )

        company = company.merge(
            counts,
            on="company_id",
            how="left",
            validate="one_to_one",
        )

        company = company.merge(
            unique_cves,
            on="company_id",
            how="left",
            validate="one_to_one",
        )

    # CVSS severity counts among configuration candidates.
    candidate_rows = observations[
        observations["evidence_status"] == CANDIDATE
    ]

    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        selected = candidate_rows[
            candidate_rows["severity"] == level
        ]

        counts = (
            selected.groupby("company_id")
            .size()
            .rename(f"{level.lower()}_candidate_observations")
        )

        company = company.merge(
            counts,
            on="company_id",
            how="left",
            validate="one_to_one",
        )

    # Determine the highest review priority per company.
    observations["priority_rank"] = (
        observations["ip_cve_review_priority"].map(PRIORITY_RANK)
    )

    best_priority = (
        observations.groupby("company_id")["priority_rank"]
        .min()
        .rename("best_priority_rank")
    )

    company = company.merge(
        best_priority,
        on="company_id",
        how="left",
        validate="one_to_one",
    )

    reverse_priority = {
        value: key for key, value in PRIORITY_RANK.items()
    }

    company["company_review_priority"] = (
        company["best_priority_rank"]
        .map(reverse_priority)
    )

    company["data_status"] = "HAS_INDEXED_CVE_OBSERVATIONS"

    company.loc[
        company["ip_cve_observations"].isna(),
        "data_status",
    ] = "NO_INDEXED_CVE_OBSERVATIONS"

    company.loc[
        company["data_status"] == "NO_INDEXED_CVE_OBSERVATIONS",
        "company_review_priority",
    ] = "NO_INDEXED_CVE_OBSERVATIONS"

    # Fill observation counts with zero only.
    # Do not convert missing EPSS/CVSS scores to zero.
    count_columns = [
        column for column in company.columns
        if column.endswith("_observations")
        or column.endswith("_unique_cves")
        or column in [
            "ip_cve_observations",
            "unique_cves_observed",
            "unique_ips_observed",
        ]
    ]

    for column in count_columns:
        company[column] = company[column].fillna(0).astype(int)

    company["methodology_note"] = (
        "Review priority is an evidence-based triage label, "
        "not a confirmed vulnerability or overall security rating."
    )

    company = company.sort_values(
        ["company_review_priority", "company_id"],
        na_position="last",
    )

    company.to_csv(
        COMPANY_OUTPUT,
        index=False,
        encoding="utf-8-sig",
    )


    # ==================================================
    # GENERATE METHODOLOGY DOCUMENT
    # ==================================================

    DOCS.mkdir(parents=True, exist_ok=True)

    methodology = f"""# Risk Prioritization Methodology

Generated: {datetime.now(timezone.utc).isoformat()}

## Purpose

This stage combines passive Shodan/NVD IP-CVE correlation observations
with CISA Known Exploited Vulnerabilities (KEV) catalog membership and
FIRST Exploit Prediction Scoring System (EPSS) scores.

It creates an IP-CVE review dataset and a company-level summary.

## Inputs

- `data/processed/ip_cve_correlation.csv`
- `data/processed/cisa_kev_enrichment.csv`
- `data/processed/epss_enrichment.csv`
- `data/processed/shared_ip_inventory.csv`
- `data/processed/final_cohort.csv`

## Evidence interpretation

A `CONFIGURATION_MATCH_CANDIDATE` means the observed CPE data matched
the evaluated NVD configuration criteria. It is not proof that the
company operates the affected component or that the vulnerability
is exploitable on the observed asset.

`NEEDS_MANUAL_REVIEW`, `CONFIGURATION_NOT_SATISFIED`, and `NO_MATCH`
remain separate evidence outcomes.

CISA KEV membership is a known-exploitation signal at the CVE level.
It does not prove exploitation of a company-associated IP.

EPSS is a probability estimate, not evidence that exploitation
occurred. Scores are retained as continuous values.

## Review priority rules

The following labels prioritize further investigation:

| Label | Rule |
|---|---|
| P1_KEV_CANDIDATE | Configuration-match candidate and CVE is listed in CISA KEV |
| P2_HIGH_EPSS_CANDIDATE | Configuration-match candidate and EPSS >= {EPSS_HIGH_REVIEW_THRESHOLD:.2f}, but not P1 |
| P3_CONFIGURATION_CANDIDATE | Other configuration-match candidates |
| P4_MANUAL_REVIEW | Evidence status is NEEDS_MANUAL_REVIEW |
| P5_NO_CURRENT_CONFIGURATION_MATCH | NO_MATCH or CONFIGURATION_NOT_SATISFIED |
| NO_INDEXED_CVE_OBSERVATIONS | No IP-CVE observations were present for the cohort company |

The EPSS {EPSS_HIGH_REVIEW_THRESHOLD:.2f} threshold is an operational
research triage threshold selected for this project. It is not an
official FIRST risk category or universal security threshold.

CVSS severity, KEV membership, EPSS probability and configuration
evidence are kept as separate fields. No arbitrary weighted score
is calculated.

## Company aggregation

The company dataset retains all companies in `final_cohort.csv`,
including companies without indexed CVE observations.

Observation counts represent IP-CVE records. Unique CVE counts
deduplicate CVE identifiers within each company. The same CVE may
appear on multiple IPs and therefore contribute multiple
IP-CVE observations.

Shared-IP attribution is retained as a separate field. Current
cross-checks found no shared-IP-associated observations among the
existing IP-CVE correlation records.

## Outputs

- `data/processed/ip_cve_risk_prioritization.csv`
- `data/processed/company_risk_prioritization.csv`

## Important limitations

1. Shodan InternetDB data are indexed observations and may be stale.
2. CPE observations do not independently prove component ownership.
3. Configuration-match candidates are not confirmed vulnerabilities.
4. KEV and EPSS signals do not prove company compromise.
5. Missing indexed observations do not mean absence of exposure.
6. Shared cloud/CDN infrastructure may complicate attribution.
7. Results are intended for passive research triage, not certification
   or a definitive security rating.
"""

    METHOD_FILE.write_text(
        methodology,
        encoding="utf-8",
    )


    # ==================================================
    # FINAL VALIDATION AND SUMMARY
    # ==================================================

    saved_ip = pd.read_csv(IP_OUTPUT)
    saved_company = pd.read_csv(COMPANY_OUTPUT)

    if len(saved_ip) != len(correlation):
        raise RuntimeError("IP-CVE output row count validation failed.")

    if saved_ip.duplicated(["ip_address", "cve_id"]).any():
        raise RuntimeError("Duplicate IP-CVE keys in output.")

    if len(saved_company) != len(cohort):
        raise RuntimeError("Company output row count validation failed.")

    if saved_company["company_id"].nunique() != len(cohort):
        raise RuntimeError("Company uniqueness validation failed.")

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_ip_cve_observations": len(correlation),
        "output_ip_cve_observations": len(saved_ip),
        "unique_cves": int(saved_ip["cve_id"].nunique()),
        "unique_ips": int(saved_ip["ip_address"].nunique()),
        "companies_in_cohort": len(cohort),
        "companies_in_output": len(saved_company),
        "kev_configuration_match_observations": int(
            saved_ip["kev_configuration_match_flag"].sum()
        ),
        "high_epss_configuration_candidate_observations": int(
            saved_ip["epss_high_configuration_candidate_flag"].sum()
        ),
        "configuration_match_candidates": int(
            saved_ip["configuration_match_flag"].sum()
        ),
        "manual_review_observations": int(
            saved_ip["manual_review_flag"].sum()
        ),
        "companies_without_indexed_cve_observations": int(
            (saved_company["data_status"] == "NO_INDEXED_CVE_OBSERVATIONS").sum()
        ),
        "duplicate_ip_cve_keys": int(
            saved_ip.duplicated(["ip_address", "cve_id"]).sum()
        ),
    }

    summary_file = DATA / "risk_prioritization_summary.json"

    summary_file.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("RISK PRIORITIZATION COMPLETED")
    print("=" * 65)

    for key, value in summary.items():
        print(f"{key}: {value}")

    print("\nReview priority distribution:")
    print(
        saved_ip["ip_cve_review_priority"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nCompany review priority distribution:")
    print(
        saved_company["company_review_priority"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nOutputs:")
    print(IP_OUTPUT)
    print(COMPANY_OUTPUT)
    print(METHOD_FILE)
    print(summary_file)


if __name__ == "__main__":
    main()
