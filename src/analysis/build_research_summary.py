
import pandas as pd
from pathlib import Path

BASE = Path("data")
PROCESSED = BASE / "processed"
OUTPUT = PROCESSED / "research_summary.csv"

FILES = {
    "cohort": PROCESSED / "final_cohort.csv",
    "coverage": PROCESSED / "collection_coverage.csv",
    "company_comparison": PROCESSED / "company_comparison.csv",
    "company_findings": PROCESSED / "company_findings.csv",
    "comparative_findings": PROCESSED / "comparative_findings.csv",
    "correlation": PROCESSED / "ip_cve_correlation.csv",
    "company_severity": PROCESSED / "company_severity.csv",
    "severity_analysis": PROCESSED / "severity_analysis.csv",
    "shared_ips": PROCESSED / "shared_ip_inventory.csv",
    "shared_summary": PROCESSED / "shared_ip_summary.csv",
    "risk_register": PROCESSED / "risk_register.csv",
    "framework_mapping": PROCESSED / "framework_mapping.csv",
    "ct_coverage": PROCESSED / "combined_ct_coverage.csv",
    "nvd": PROCESSED / "nvd_cve_details.csv",
    "shodan_cves": PROCESSED / "shodan_cve_inventory.csv",
}


def read_csv(key):
    path = FILES[key]
    if not path.exists():
        raise FileNotFoundError(f"Required input missing: {path}")
    return pd.read_csv(path, dtype=str).fillna("")


def add(rows, category, metric, value, unit, interpretation):
    rows.append({
        "category": category,
        "metric": metric,
        "value": value,
        "unit": unit,
        "interpretation": interpretation,
    })


cohort = read_csv("cohort")
coverage = read_csv("coverage")
comparison = read_csv("company_comparison")
findings = read_csv("company_findings")
comparative = read_csv("comparative_findings")
correlation = read_csv("correlation")
company_severity = read_csv("company_severity")
severity = read_csv("severity_analysis")
shared = read_csv("shared_ips")
shared_summary = read_csv("shared_summary")
risks = read_csv("risk_register")
framework = read_csv("framework_mapping")
ct = read_csv("ct_coverage")
nvd = read_csv("nvd")
shodan_cves = read_csv("shodan_cves")

# Confirm all company-level datasets represent the same cohort.
cohort_ids = set(cohort["company_id"])
for key, frame in [
    ("coverage", coverage),
    ("company_comparison", comparison),
    ("company_findings", findings),
    ("company_severity", company_severity),
    ("CT coverage", ct),
]:
    if set(frame["company_id"]) != cohort_ids:
        raise ValueError(f"{key} company IDs do not match the cohort")

if len(cohort) != 35 or len(cohort_ids) != 35:
    raise ValueError("Expected exactly 35 unique cohort companies")

rows = []

# Cohort metrics.
add(rows, "Cohort", "Selected companies", len(cohort), "companies",
    "All selected companies in the research cohort.")
add(rows, "Cohort", "Large companies",
    (cohort["size_category"] == "Large").sum(), "companies",
    "Companies classified using the project's revenue threshold.")
add(rows, "Cohort", "Mid-sized companies",
    (cohort["size_category"] == "Mid-sized").sum(), "companies",
    "Companies classified using the project's revenue threshold.")
add(rows, "Cohort", "Companies with parent-domain attribution limitation",
    (cohort["domain_relationship"].str.strip() != "").sum(), "companies",
    "OFSS uses the Oracle parent-company domain.")

# CT and collection metrics.
for col, label in [
    ("combined_unique_dns_names", "CT company-DNS pairs"),
    ("dns_observations", "DNS observations"),
    ("dns_successful_records", "Successful DNS lookups"),
    ("dns_unsuccessful_records", "Unsuccessful DNS lookups"),
    ("asn_ip_associations", "ASN company-IP associations"),
    ("asn_successful_ip_associations", "Successful ASN associations"),
    ("shodan_ip_associations", "Shodan company-IP associations"),
    ("shodan_successful_responses", "Shodan successful responses"),
    ("shodan_no_data_responses", "Shodan no_data responses"),
]:
    add(rows, "Collection", label,
        pd.to_numeric(coverage[col], errors="coerce").sum(),
        "observations/associations",
        "Sum across companies; shared IP associations may be counted more than once."
        if "IP" in label or "Shodan" in label or "ASN" in label
        else "Collected lookup or CT observation count.")

add(rows, "Collection", "Companies with CT names",
    (pd.to_numeric(coverage["combined_unique_dns_names"], errors="coerce") > 0).sum(),
    "companies", "Companies with at least one CT-discovered DNS name.")
add(rows, "Collection", "Companies with DNS observations",
    (pd.to_numeric(coverage["dns_observations"], errors="coerce") > 0).sum(),
    "companies", "Companies represented in DNS observations.")
add(rows, "Collection", "Companies with Shodan associations",
    (pd.to_numeric(coverage["shodan_ip_associations"], errors="coerce") > 0).sum(),
    "companies", "Companies with attributable Shodan IP associations.")

# IP and shared infrastructure metrics.
add(rows, "Infrastructure", "Unique global IPs in ASN dataset",
    shared["ip_address"].nunique(), "IP addresses",
    "Unique IPs in the ASN-enriched global IP dataset.")
add(rows, "Infrastructure", "Single-company-associated IPs",
    (pd.to_numeric(shared["associated_company_count"], errors="coerce") == 1).sum(),
    "IP addresses", "Associated with one selected company in this dataset.")
add(rows, "Infrastructure", "Shared IPs",
    (pd.to_numeric(shared["associated_company_count"], errors="coerce") > 1).sum(),
    "IP addresses", "Associated with multiple selected companies.")
add(rows, "Infrastructure", "Maximum companies associated with one IP",
    pd.to_numeric(shared["associated_company_count"], errors="coerce").max(),
    "companies", "Maximum observed association count for one IP.")

# CVE and evidence metrics.
add(rows, "CVE", "IP-CVE observations", len(correlation),
    "observations", "Shodan-reported IP-CVE pairs after correlation.")
add(rows, "CVE", "Distinct CVEs in Shodan inventory",
    shodan_cves["cve_id"].nunique(), "CVE IDs",
    "Distinct CVE identifiers reported by Shodan.")
add(rows, "CVE", "Distinct CVEs enriched from NVD",
    nvd["cve_id"].nunique(), "CVE IDs",
    "Distinct CVEs with NVD detail records.")
add(rows, "CVE", "CVE-bearing IPs",
    correlation["ip_address"].nunique(), "IP addresses",
    "Unique IPs with at least one Shodan-reported CVE.")

for status, label in [
    ("CONFIGURATION_MATCH_CANDIDATE", "Configuration-match candidates"),
    ("NEEDS_MANUAL_REVIEW", "Manual-review observations"),
    ("NO_MATCH", "No-match observations"),
    ("CONFIGURATION_NOT_SATISFIED", "Configuration-not-satisfied observations"),
]:
    count = (correlation["evidence_status"] == status).sum()
    add(rows, "CVE evidence", label, count, "IP-CVE observations",
        "Evidence classification; not confirmation of a vulnerability.")

# Severity metrics.
for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
    count = (correlation["severity"].str.upper() == level).sum()
    add(rows, "Severity", level.title(), count, "IP-CVE observations",
        "CVSS severity observations, not confirmed company risk.")

add(rows, "Severity", "High and Critical observations",
    correlation["severity"].str.upper().isin(["HIGH", "CRITICAL"]).sum(),
    "IP-CVE observations", "Combined High and Critical CVSS observations.")

# Company coverage and findings.
add(rows, "Company analysis", "Companies with CVE observations",
    (pd.to_numeric(company_severity["total_ip_cve_observations"], errors="coerce") > 0).sum(),
    "companies", "Companies with Shodan-reported CVE observations.")
add(rows, "Company analysis", "Companies without CVE observations",
    (pd.to_numeric(company_severity["total_ip_cve_observations"], errors="coerce") == 0).sum(),
    "companies", "No CVE observations returned; not proof of zero vulnerabilities.")

# Risk and framework metrics.
add(rows, "Research governance", "Documented research risks",
    len(risks), "risks", "Risks and limitations recorded in the risk register.")
add(rows, "Framework mapping", "Framework-control mappings",
    len(framework), "mappings", "Thematic mappings; not evidence of company compliance.")

# Collection dates.
date_files = {
    "Cert Spotter": BASE / "raw/ct_subdomains.csv",
    "CTLogs.dev": BASE / "raw/ctlogs_subdomains.csv",
    "DNS": BASE / "raw/dns_ip_observations.csv",
    "RIPEstat ASN": BASE / "raw/ip_asn_observations.csv",
    "Shodan InternetDB": BASE / "raw/shodan_internetdb_observations.csv",
}

for source, path in date_files.items():
    if not path.exists():
        continue
    frame = pd.read_csv(path, usecols=["observed_at_utc"])
    dates = pd.to_datetime(frame["observed_at_utc"], errors="coerce", utc=True)
    if dates.notna().any():
        add(rows, "Collection period", f"{source} earliest observation",
            dates.min().isoformat(), "UTC timestamp",
            "Earliest recorded collection timestamp.")
        add(rows, "Collection period", f"{source} latest observation",
            dates.max().isoformat(), "UTC timestamp",
            "Latest recorded collection timestamp.")

summary = pd.DataFrame(rows)

if summary["metric"].duplicated().any():
    raise ValueError("Duplicate metric names in summary")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
summary.to_csv(OUTPUT, index=False)

print("Research summary created.")
print("Output:", OUTPUT.resolve())
print("Metrics:", len(summary))
print("\nMetrics by category:")
print(summary.groupby("category").size().to_string())
print("\nKey totals:")
print(summary[
    summary["metric"].isin([
        "Selected companies",
        "CT company-DNS pairs",
        "DNS observations",
        "Unique global IPs in ASN dataset",
        "Shared IPs",
        "IP-CVE observations",
        "Distinct CVEs in Shodan inventory",
        "Distinct CVEs enriched from NVD",
        "Configuration-match candidates",
        "Manual-review observations",
        "No-match observations",
        "Configuration-not-satisfied observations",
        "High and Critical observations",
    ])
][["metric", "value", "unit"]].to_string(index=False))
