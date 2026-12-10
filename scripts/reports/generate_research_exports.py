
from pathlib import Path
from datetime import datetime, timezone
import json
import re
import zipfile

import pandas as pd


# ==================================================
# CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[2]

PROCESSED = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"

REPORTS = ROOT / "reports"
EXPORTS = REPORTS / "exports"

CSV_DIR = EXPORTS / "csv"
JSON_DIR = EXPORTS / "json"

PROFILE_DIR = REPORTS / "company_profiles"
PROFILE_JSON_DIR = PROFILE_DIR / "json"
PROFILE_MD_DIR = PROFILE_DIR / "markdown"

COHORT_FILE = PROCESSED / "final_cohort.csv"
GENERATED_AT = datetime.now(timezone.utc).isoformat()

CONSOLIDATED_JSON = EXPORTS / "consolidated_research_data.json"
MANIFEST_CSV = EXPORTS / "dataset_manifest.csv"
MANIFEST_JSON = EXPORTS / "dataset_manifest.json"

PROFILE_INDEX_CSV = PROFILE_DIR / "company_profiles_index.csv"
PROFILE_INDEX_JSON = PROFILE_DIR / "company_profiles_index.json"

ZIP_OUTPUT = REPORTS / "complete_research_exports.zip"

# Large binary/raw feed files are intentionally excluded.
# All CSV files in data/raw and data/processed are included.


# ==================================================
# HELPERS
# ==================================================

def load_csv(path):
    try:
        return pd.read_csv(path, low_memory=False)
    except Exception as error:
        raise RuntimeError(
            f"Could not read {path}: {error}"
        ) from error


def records_from_df(df):
    clean = df.copy()

    # Convert timestamps and unsupported objects safely.
    clean = clean.astype(object).where(pd.notna(clean), None)

    return json.loads(
        clean.to_json(
            orient="records",
            force_ascii=False,
            date_format="iso",
        )
    )


def safe_filename(value):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value))


def normalise(value):
    return re.sub(
        r"\s+",
        " ",
        str(value or "").strip().lower(),
    )


def split_ids(value):
    return {
        item.strip()
        for item in re.split(r"[;,|]", str(value or ""))
        if item.strip()
    }


def company_dataset_rows(df, company_id, company_name):
    if df.empty:
        return df.copy()

    # Prefer explicit company IDs.
    if "company_id" in df.columns:
        return df[
            df["company_id"].astype(str).str.strip()
            == str(company_id)
        ].copy()

    # Handle datasets with multiple company IDs.
    if "company_ids" in df.columns:
        mask = df["company_ids"].apply(
            lambda value: str(company_id) in split_ids(value)
        )
        return df[mask].copy()

    # Fall back to exact company-name matching.
    name_columns = [
        column for column in [
            "company_name",
            "current_legal_name",
        ]
        if column in df.columns
    ]

    for column in name_columns:
        mask = (
            df[column].astype(str).apply(normalise)
            == normalise(company_name)
        )

        return df[mask].copy()

    if "company_names" in df.columns:
        target = normalise(company_name)

        mask = df["company_names"].apply(
            lambda value: target in {
                normalise(item)
                for item in re.split(r"[;|]", str(value or ""))
            }
        )

        return df[mask].copy()

    return df.iloc[0:0].copy()


def get_value(row, *columns, default="N/A"):
    for column in columns:
        value = row.get(column)

        if value is not None and pd.notna(value) and str(value).strip():
            return value

    return default


# ==================================================
# CREATE OUTPUT DIRECTORIES
# ==================================================

for folder in [
    CSV_DIR,
    JSON_DIR,
    PROFILE_JSON_DIR,
    PROFILE_MD_DIR,
]:
    folder.mkdir(parents=True, exist_ok=True)


# ==================================================
# LOAD COMPANY COHORT
# ==================================================

print("=" * 65)
print("RESEARCH EXPORT AND COMPANY PROFILE GENERATOR")
print("=" * 65)

if not COHORT_FILE.exists():
    raise FileNotFoundError(
        f"Final cohort missing: {COHORT_FILE}"
    )

cohort = load_csv(COHORT_FILE)

required = {
    "company_id",
    "current_legal_name",
    "official_domain",
    "size_category",
}

missing = required - set(cohort.columns)

if missing:
    raise ValueError(
        f"final_cohort.csv missing required columns: {sorted(missing)}"
    )

cohort["company_id"] = cohort["company_id"].astype(str).str.strip()

if cohort["company_id"].duplicated().any():
    raise ValueError("Duplicate company IDs found in final cohort.")

print("Companies in final cohort:", len(cohort))


# ==================================================
# LOAD ALL CSV DATASETS
# ==================================================

datasets = {}
dataset_sources = {}

for source_name, folder in [
    ("processed", PROCESSED),
    ("raw", RAW),
]:
    if not folder.exists():
        continue

    for path in sorted(folder.glob("*.csv")):
        if path.stem in {"ip_cve_correlation_before_negation_fix", "ip_cve_correlation_preliminary_backup"}:
            print(f"Excluded historical backup from final exports: {path.name}")
            continue
        key = f"{source_name}__{path.stem}"

        df = load_csv(path)

        datasets[key] = df
        dataset_sources[key] = str(path.relative_to(ROOT))

print("Datasets discovered:", len(datasets))


# ==================================================
# EXPORT EACH CSV AND JSON DATASET
# ==================================================

manifest = []
consolidated = {}

for key, df in datasets.items():

    csv_name = f"{safe_filename(key)}.csv"
    json_name = f"{safe_filename(key)}.json"

    csv_path = CSV_DIR / csv_name
    json_path = JSON_DIR / json_name

    df.to_csv(
        csv_path,
        index=False,
        encoding="utf-8-sig",
    )

    records = records_from_df(df)

    json_path.write_text(
        json.dumps(
            records,
            ensure_ascii=False,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    consolidated[key] = records

    manifest.append({
        "dataset": key,
        "source_path": dataset_sources[key],
        "rows": len(df),
        "columns": len(df.columns),
        "csv_export": str(csv_path.relative_to(ROOT)),
        "json_export": str(json_path.relative_to(ROOT)),
    })

    print(
        f"Exported: {key} | "
        f"Rows: {len(df):,} | "
        f"Columns: {len(df.columns)}"
    )


# ==================================================
# CONSOLIDATED RESEARCH JSON
# ==================================================

consolidated_payload = {
    "project_title": (
        "Passive OSINT-Based Attack Surface Discovery and "
        "Comparative Security Analysis of 35 Indian IT Companies"
    ),
    "generated_at_utc": GENERATED_AT,
    "company_count": len(cohort),
    "size_categories": {
        str(key): int(value)
        for key, value in cohort["size_category"].value_counts().items()
    },
    "dataset_count": len(datasets),
    "datasets": consolidated,
}

CONSOLIDATED_JSON.write_text(
    json.dumps(
        consolidated_payload,
        indent=2,
        ensure_ascii=False,
        default=str,
    ),
    encoding="utf-8",
)

print("\nConsolidated JSON generated.")


# ==================================================
# DATASET MANIFEST
# ==================================================

manifest_df = pd.DataFrame(manifest)

manifest_df.to_csv(
    MANIFEST_CSV,
    index=False,
    encoding="utf-8-sig",
)

MANIFEST_JSON.write_text(
    json.dumps(
        manifest,
        indent=2,
        ensure_ascii=False,
    ),
    encoding="utf-8",
)


# ==================================================
# GENERATE 35 COMPANY PROFILES
# ==================================================

company_profile_index = []

risk_company = datasets.get(
    "processed__company_risk_prioritization",
    pd.DataFrame(),
)

risk_ip = datasets.get(
    "processed__ip_cve_risk_prioritization",
    pd.DataFrame(),
)

certificate_status = datasets.get(
    "processed__certificate_collection_status",
    pd.DataFrame(),
)

certificate_observations = datasets.get(
    "raw__certificate_metadata_observations",
    pd.DataFrame(),
)

for _, company_row in cohort.iterrows():

    company_id = str(company_row["company_id"]).strip()
    company_name = str(company_row["current_legal_name"]).strip()
    domain = str(company_row["official_domain"]).strip()
    size = str(company_row["size_category"]).strip()

    metadata = company_row.to_dict()

    # All related datasets for this company.
    company_datasets = {}

    for key, df in datasets.items():
        related = company_dataset_rows(
            df,
            company_id,
            company_name,
        )

        if not related.empty:
            company_datasets[key] = records_from_df(related)

    # Company-level risk summary.
    risk_summary = {}

    if not risk_company.empty and "company_id" in risk_company.columns:
        match = risk_company[
            risk_company["company_id"].astype(str).str.strip()
            == company_id
        ]

        if not match.empty:
            risk_summary = match.iloc[0].to_dict()

    # IP-CVE findings.
    ip_rows = company_dataset_rows(
        risk_ip,
        company_id,
        company_name,
    )

    # Certificate data.
    cert_rows = company_dataset_rows(
        certificate_observations,
        company_id,
        company_name,
    )

    cert_status_rows = company_dataset_rows(
        certificate_status,
        company_id,
        company_name,
    )

    # Counts.
    unique_cves = (
        ip_rows["cve_id"].nunique()
        if not ip_rows.empty and "cve_id" in ip_rows.columns
        else 0
    )

    kev_matches = 0
    high_epss_candidates = 0
    manual_reviews = 0

    if not ip_rows.empty:
        if "kev_configuration_match_flag" in ip_rows.columns:
            kev_matches = int(
                ip_rows["kev_configuration_match_flag"]
                .astype(str)
                .str.lower()
                .isin(["true", "1"])
                .sum()
            )

        if "epss_high_configuration_candidate_flag" in ip_rows.columns:
            high_epss_candidates = int(
                ip_rows["epss_high_configuration_candidate_flag"]
                .astype(str)
                .str.lower()
                .isin(["true", "1"])
                .sum()
            )

        if "manual_review_flag" in ip_rows.columns:
            manual_reviews = int(
                ip_rows["manual_review_flag"]
                .astype(str)
                .str.lower()
                .isin(["true", "1"])
                .sum()
            )

    collection_status = "NOT_AVAILABLE"

    if not cert_status_rows.empty:
        collection_status = get_value(
            cert_status_rows.iloc[0],
            "collection_status",
        )

    summary = {
        "ip_cve_observations": len(ip_rows),
        "unique_cves_observed": int(unique_cves),
        "unique_ips_observed": (
            int(ip_rows["ip_address"].nunique())
            if not ip_rows.empty and "ip_address" in ip_rows.columns
            else 0
        ),
        "kev_configuration_match_observations": kev_matches,
        "high_epss_configuration_candidate_observations": high_epss_candidates,
        "manual_review_observations": manual_reviews,
        "certificate_observations": len(cert_rows),
        "certificate_collection_status": collection_status,
        "company_review_priority": get_value(
            risk_summary,
            "company_review_priority",
        ),
        "data_status": get_value(
            risk_summary,
            "data_status",
        ),
    }

    profile = {
        "project_title": consolidated_payload["project_title"],
        "generated_at_utc": GENERATED_AT,
        "company": metadata,
        "summary": summary,
        "company_risk_summary": risk_summary,
        "datasets": company_datasets,
        "interpretation_note": (
            "Passive OSINT observations are research evidence, "
            "not confirmation of exploitable vulnerabilities or compromise. "
            "Missing observations do not establish absence of exposure."
        ),
    }

    # Company JSON profile.
    json_path = PROFILE_JSON_DIR / f"{company_id}.json"

    json_path.write_text(
        json.dumps(
            profile,
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
        encoding="utf-8",
    )

    # Company Markdown profile.
    md_path = PROFILE_MD_DIR / f"{company_id}.md"

    markdown = f"""# {company_name}

## Company Information

| Field | Value |
|---|---|
| Company ID | {company_id} |
| Official domain | {domain} |
| Size category | {size} |
| Domain relationship | {get_value(metadata, 'domain_relationship')} |

## Passive OSINT Research Summary

| Metric | Result |
|---|---:|
| IP-CVE observations | {summary['ip_cve_observations']} |
| Unique CVEs observed | {summary['unique_cves_observed']} |
| Unique IPs observed | {summary['unique_ips_observed']} |
| KEV configuration-match observations | {kev_matches} |
| High-EPSS configuration candidates | {high_epss_candidates} |
| Manual-review observations | {manual_reviews} |
| Certificate observations | {len(cert_rows)} |
| Certificate collection status | {collection_status} |

## Company Review Priority

**{summary['company_review_priority']}**

Data status: {summary['data_status']}

## Available Research Datasets

"""

    if company_datasets:
        for dataset_name, records in sorted(company_datasets.items()):
            markdown += f"- {dataset_name}: {len(records)} associated records\n"
    else:
        markdown += "No company-linked records found in the exported datasets.\n"

    markdown += """
## Interpretation and Limitations

- This profile summarizes available passive public-data observations.
- A CVE configuration-match candidate is not a confirmed vulnerability.
- KEV membership and EPSS probability do not prove company compromise.
- Certificate-list observations are not equivalent to complete certificate details.
- Missing indexed observations do not establish absence of exposure.
- Company and infrastructure attribution can have limitations.

## Research Scope

Passive OSINT-based attack-surface discovery and comparative analysis.
No active vulnerability scanning or exploitation is represented by this profile.
"""

    md_path.write_text(markdown, encoding="utf-8")

    company_profile_index.append({
        "company_id": company_id,
        "company_name": company_name,
        "official_domain": domain,
        "size_category": size,
        "ip_cve_observations": summary["ip_cve_observations"],
        "unique_cves_observed": summary["unique_cves_observed"],
        "kev_configuration_match_observations": kev_matches,
        "high_epss_configuration_candidate_observations": high_epss_candidates,
        "certificate_observations": len(cert_rows),
        "certificate_collection_status": collection_status,
        "company_review_priority": summary["company_review_priority"],
        "json_profile": str(json_path.relative_to(ROOT)),
        "markdown_profile": str(md_path.relative_to(ROOT)),
    })

    print(
        f"Generated profile: {company_id} | "
        f"{company_name}"
    )


# ==================================================
# SAVE PROFILE INDEX
# ==================================================

profile_index = pd.DataFrame(company_profile_index)

if len(profile_index) != len(cohort):
    raise RuntimeError(
        "Company profile count does not match cohort count."
    )

if profile_index["company_id"].nunique() != len(cohort):
    raise RuntimeError("Duplicate company profiles detected.")

profile_index.to_csv(
    PROFILE_INDEX_CSV,
    index=False,
    encoding="utf-8-sig",
)

PROFILE_INDEX_JSON.write_text(
    json.dumps(
        company_profile_index,
        indent=2,
        ensure_ascii=False,
    ),
    encoding="utf-8",
)


# ==================================================
# CREATE ZIP BUNDLE
# ==================================================

with zipfile.ZipFile(
    ZIP_OUTPUT,
    "w",
    compression=zipfile.ZIP_DEFLATED,
) as archive:

    for folder in [
        CSV_DIR,
        JSON_DIR,
        PROFILE_JSON_DIR,
        PROFILE_MD_DIR,
    ]:
        for path in folder.rglob("*"):
            if path.is_file():
                archive.write(
                    path,
                    path.relative_to(REPORTS),
                )

    for path in [
        CONSOLIDATED_JSON,
        MANIFEST_CSV,
        MANIFEST_JSON,
        PROFILE_INDEX_CSV,
        PROFILE_INDEX_JSON,
    ]:
        if path.exists():
            archive.write(
                path,
                path.relative_to(REPORTS),
            )


# ==================================================
# FINAL VALIDATION
# ==================================================

print("\n" + "=" * 65)
print("RESEARCH EXPORT GENERATION COMPLETED")
print("=" * 65)

print("Companies:", len(profile_index))
print("Datasets exported:", len(manifest_df))
print("CSV files:", len(list(CSV_DIR.glob("*.csv"))))
print("JSON dataset files:", len(list(JSON_DIR.glob("*.json"))))
print("Company JSON profiles:", len(list(PROFILE_JSON_DIR.glob("*.json"))))
print("Company Markdown profiles:", len(list(PROFILE_MD_DIR.glob("*.md"))))

print("\nKey outputs:")
print("Consolidated JSON:", CONSOLIDATED_JSON)
print("Dataset manifest:", MANIFEST_CSV)
print("Company profile index:", PROFILE_INDEX_CSV)
print("ZIP bundle:", ZIP_OUTPUT)

print("\nAll company IDs:")
print(", ".join(profile_index["company_id"].tolist()))

print("\nValidation: PASSED")
