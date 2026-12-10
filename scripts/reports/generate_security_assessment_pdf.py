
from pathlib import Path
from datetime import datetime, timezone
import html
import json

import pandas as pd

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    LongTable,
    TableStyle,
    PageBreak,
    KeepTogether,
)


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"

REPORTS = ROOT / "reports"
REPORTS.mkdir(exist_ok=True)

OUTPUT = (
    REPORTS
    / "Passive_OSINT_Attack_Surface_Assessment_Report.pdf"
)

METRICS_OUTPUT = (
    REPORTS
    / "pdf_report_metrics.json"
)

GENERATED_AT = datetime.now(timezone.utc)

PAGE_SIZE = landscape(A4)
PAGE_WIDTH, PAGE_HEIGHT = PAGE_SIZE

# ============================================================
# LOAD DATASETS
# ============================================================

def load_csv(folder, filename):
    path = folder / filename

    if not path.exists():
        print("Optional dataset unavailable:", filename)
        return pd.DataFrame()

    try:
        return pd.read_csv(path, low_memory=False)
    except Exception as error:
        print("Dataset loading error:", filename, error)
        return pd.DataFrame()


cohort = load_csv(DATA, "final_cohort.csv")
comparison = load_csv(DATA, "company_comparison.csv")
comparative = load_csv(DATA, "comparative_findings.csv")

coverage = load_csv(DATA, "collection_coverage.csv")
ct_coverage = load_csv(DATA, "combined_ct_coverage.csv")

dns_summary = load_csv(
    DATA, "dns_security_company_summary.csv"
)

cname = load_csv(
    DATA, "cname_target_assessment.csv"
)

certificates = load_csv(
    RAW, "certificate_metadata_observations.csv"
)

cert_status = load_csv(
    DATA, "certificate_collection_status.csv"
)

correlation = load_csv(
    DATA, "ip_cve_correlation.csv"
)

ip_risk = load_csv(
    DATA, "ip_cve_risk_prioritization.csv"
)

company_risk = load_csv(
    DATA, "company_risk_prioritization.csv"
)

kev = load_csv(
    DATA, "cisa_kev_enrichment.csv"
)

epss = load_csv(
    DATA, "epss_enrichment.csv"
)

nvd = load_csv(
    DATA, "nvd_cve_details.csv"
)

shared = load_csv(
    DATA, "shared_ip_inventory.csv"
)

shared_summary = load_csv(
    DATA, "shared_ip_summary.csv"
)

risk_register = load_csv(
    DATA, "risk_register.csv"
)

framework = load_csv(
    DATA, "framework_mapping.csv"
)

shodan = load_csv(
    RAW, "shodan_internetdb_observations.csv"
)

dns_raw = load_csv(
    RAW, "dns_ip_observations.csv"
)

asn_raw = load_csv(
    RAW, "ip_asn_observations.csv"
)


# ============================================================
# DATA HELPERS
# ============================================================

def num(df, column):
    if df.empty or column not in df.columns:
        return pd.Series(dtype=float)

    return pd.to_numeric(
        df[column],
        errors="coerce",
    )


def count_equal(df, column, value):
    if df.empty or column not in df.columns:
        return 0

    return int(
        (
            df[column].astype(str).str.strip().str.lower()
            == str(value).strip().lower()
        ).sum()
    )


def unique_count(df, column):
    if df.empty or column not in df.columns:
        return 0

    return int(df[column].nunique())


def safe_percent(value, total):
    if not total:
        return "N/A"

    return f"{100 * value / total:.1f}%"


def shorten(value, limit=115):
    if pd.isna(value):
        return "N/A"

    value = str(value).replace("\n", " ").strip()

    if len(value) > limit:
        return value[:limit - 3] + "..."

    return value


def fmt(value):
    if pd.isna(value):
        return "N/A"

    if isinstance(value, (int,)):
        return f"{value:,}"

    try:
        if isinstance(value, float):
            return f"{value:,.2f}"
    except (ValueError, TypeError):
        pass

    return str(value)


def boolean_true(series):
    return series.astype(str).str.strip().str.lower().isin(
        ["true", "1", "yes"]
    )


# ============================================================
# CALCULATE RESEARCH METRICS
# ============================================================

company_count = len(cohort)

large_count = 0
mid_count = 0

if not cohort.empty and "size_category" in cohort.columns:
    sizes = cohort["size_category"].astype(str).str.lower()

    large_count = int(sizes.str.contains("large").sum())
    mid_count = int(sizes.str.contains("mid").sum())

dns_count = len(dns_raw)
asn_count = len(asn_raw)
shodan_count = len(shodan)

global_ip_count = (
    unique_count(shared, "ip_address")
)

shared_ip_count = (
    int((num(shared, "associated_company_count") > 1).sum())
    if not shared.empty else 0
)

cve_observations = len(correlation)

unique_cves = unique_count(correlation, "cve_id")
unique_cve_ips = unique_count(correlation, "ip_address")

config_candidates = count_equal(
    correlation,
    "evidence_status",
    "CONFIGURATION_MATCH_CANDIDATE",
)

manual_reviews = count_equal(
    correlation,
    "evidence_status",
    "NEEDS_MANUAL_REVIEW",
)

no_matches = count_equal(
    correlation,
    "evidence_status",
    "NO_MATCH",
)

not_satisfied = count_equal(
    correlation,
    "evidence_status",
    "CONFIGURATION_NOT_SATISFIED",
)

kev_count = (
    int(boolean_true(kev["is_kev"]).sum())
    if not kev.empty and "is_kev" in kev.columns
    else 0
)

epss_mean = (
    num(epss, "epss_score").mean()
    if not epss.empty else float("nan")
)

epss_max = (
    num(epss, "epss_score").max()
    if not epss.empty else float("nan")
)

high_epss_count = (
    int((num(epss, "epss_score") >= 0.50).sum())
    if not epss.empty else 0
)

certificate_count = len(certificates)

cert_companies = unique_count(
    certificates, "company_id"
)

cert_success = count_equal(
    cert_status, "collection_status", "SUCCESS"
)

cert_details = (
    num(cert_status, "details_collected").fillna(0).sum()
    if not cert_status.empty else 0
)

risk_p1 = count_equal(
    ip_risk,
    "ip_cve_review_priority",
    "P1_KEV_CANDIDATE",
)

risk_p2 = count_equal(
    ip_risk,
    "ip_cve_review_priority",
    "P2_HIGH_EPSS_CANDIDATE",
)

risk_p3 = count_equal(
    ip_risk,
    "ip_cve_review_priority",
    "P3_CONFIGURATION_CANDIDATE",
)

risk_p4 = count_equal(
    ip_risk,
    "ip_cve_review_priority",
    "P4_MANUAL_REVIEW",
)

risk_p5 = count_equal(
    ip_risk,
    "ip_cve_review_priority",
    "P5_NO_CURRENT_CONFIGURATION_MATCH",
)

companies_without_cves = count_equal(
    company_risk,
    "data_status",
    "NO_INDEXED_CVE_OBSERVATIONS",
)


METRICS = {
    "generated_at_utc": GENERATED_AT.isoformat(),
    "companies": company_count,
    "large_companies": large_count,
    "mid_sized_companies": mid_count,
    "dns_observations": dns_count,
    "asn_observations": asn_count,
    "shodan_observations": shodan_count,
    "global_ip_count": global_ip_count,
    "shared_ip_count": shared_ip_count,
    "ip_cve_observations": cve_observations,
    "unique_cves_in_correlation": unique_cves,
    "unique_cve_linked_ips": unique_cve_ips,
    "configuration_candidates": config_candidates,
    "manual_reviews": manual_reviews,
    "no_matches": no_matches,
    "configurations_not_satisfied": not_satisfied,
    "cisa_kev_matches": kev_count,
    "epss_records": len(epss),
    "mean_epss": (
        float(epss_mean) if pd.notna(epss_mean) else None
    ),
    "maximum_epss": (
        float(epss_max) if pd.notna(epss_max) else None
    ),
    "high_epss_records": high_epss_count,
    "certificate_observations": certificate_count,
    "certificate_companies_represented": cert_companies,
    "certificate_successful_collections": cert_success,
    "certificate_details_collected": int(cert_details),
    "risk_p1_observations": risk_p1,
    "risk_p2_observations": risk_p2,
    "risk_p3_observations": risk_p3,
    "risk_p4_observations": risk_p4,
    "risk_p5_observations": risk_p5,
    "companies_without_indexed_cves": companies_without_cves,
}


# ============================================================
# PDF STYLES
# ============================================================

styles = getSampleStyleSheet()

styles.add(ParagraphStyle(
    name="ReportTitle",
    parent=styles["Title"],
    fontName="Helvetica-Bold",
    fontSize=25,
    leading=32,
    alignment=TA_CENTER,
    textColor=colors.HexColor("#17365D"),
    spaceAfter=12,
))

styles.add(ParagraphStyle(
    name="ReportSubtitle",
    parent=styles["Normal"],
    fontSize=13,
    leading=19,
    alignment=TA_CENTER,
    textColor=colors.HexColor("#506477"),
))

styles.add(ParagraphStyle(
    name="SectionTitleCustom",
    parent=styles["Heading1"],
    fontName="Helvetica-Bold",
    fontSize=17,
    leading=22,
    textColor=colors.HexColor("#17365D"),
    spaceBefore=12,
    spaceAfter=10,
))

styles.add(ParagraphStyle(
    name="SubTitleCustom",
    parent=styles["Heading2"],
    fontSize=11,
    leading=15,
    textColor=colors.HexColor("#24527A"),
    spaceBefore=8,
    spaceAfter=6,
))

styles.add(ParagraphStyle(
    name="BodyCustom",
    parent=styles["BodyText"],
    fontSize=8.5,
    leading=13,
    alignment=TA_LEFT,
    spaceAfter=7,
))

styles.add(ParagraphStyle(
    name="SmallCustom",
    parent=styles["BodyText"],
    fontSize=7,
    leading=10,
    textColor=colors.HexColor("#555555"),
))

styles.add(ParagraphStyle(
    name="TableCellCustom",
    parent=styles["BodyText"],
    fontSize=6.8,
    leading=9,
))

styles.add(ParagraphStyle(
    name="TableHeaderCustom",
    parent=styles["BodyText"],
    fontName="Helvetica-Bold",
    fontSize=7,
    leading=9,
    textColor=colors.white,
))


# ============================================================
# DOCUMENT HELPERS
# ============================================================

story = []

doc = SimpleDocTemplate(
    str(OUTPUT),
    pagesize=PAGE_SIZE,
    rightMargin=13 * mm,
    leftMargin=13 * mm,
    topMargin=19 * mm,
    bottomMargin=17 * mm,
    title="Passive OSINT Attack Surface Assessment",
    author="Academic Research Project",
    subject="Comparative security analysis of 35 Indian IT companies",
)


def P(text, style="BodyCustom"):
    text = html.escape(str(text))

    return Paragraph(
        text,
        styles[style],
    )


def heading(text):
    story.append(
        Paragraph(
            html.escape(text),
            styles["SectionTitleCustom"],
        )
    )


def subheading(text):
    paragraph = Paragraph(html.escape(text), styles["SubTitleCustom"])
    paragraph.keepWithNext = True
    story.append(paragraph)

def body(text):
    story.append(P(text))


def note(text):
    story.append(P(text, "SmallCustom"))
    story.append(Spacer(1, 4))


def add_table(df, columns=None, max_rows=None, font_size=6.8):
    if df.empty:
        note("No records available in this dataset.")
        return

    view = df.copy()

    if columns:
        columns = [
            column for column in columns
            if column in view.columns
        ]
        view = view[columns]

    if view.empty:
        note("No applicable columns available.")
        return

    if max_rows is not None:
        view = view.head(max_rows)

    header = [
        P(str(column).replace("_", " ").title(), "TableHeaderCustom")
        for column in view.columns
    ]

    rows = [header]

    cell_style = ParagraphStyle(
        "DynamicCell",
        parent=styles["TableCellCustom"],
        fontSize=font_size,
        leading=font_size + 2,
    )

    for _, row in view.iterrows():
        rows.append([
            Paragraph(
                html.escape(shorten(value, 125)),
                cell_style,
            )
            for value in row.tolist()
        ])

    available_width = PAGE_WIDTH - 26 * mm
    col_width = available_width / len(view.columns)

    cls = LongTable if len(rows) > 15 else Table

    table = cls(
        rows,
        colWidths=[col_width] * len(view.columns),
        repeatRows=1,
        hAlign="LEFT",
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35,
         colors.HexColor("#C9D3DE")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#F1F5F9"),
        ]),
    ]))

    story.append(table)
    story.append(Spacer(1, 8))


def metric_table(items):
    df = pd.DataFrame(
        items,
        columns=["Research Metric", "Observed Result"],
    )

    add_table(df)


def page():
    story.append(PageBreak())


def section_intro(text):
    body(text)


# ============================================================
# PAGE HEADER / FOOTER
# ============================================================

def page_decor(canvas, document):
    canvas.saveState()

    width, height = PAGE_SIZE

    canvas.setStrokeColor(colors.HexColor("#D3DCE6"))
    canvas.setLineWidth(0.5)

    canvas.line(
        13 * mm,
        height - 12 * mm,
        width - 13 * mm,
        height - 12 * mm,
    )

    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#627386"))

    canvas.drawString(
        13 * mm,
        height - 9 * mm,
        "PASSIVE OSINT ATTACK SURFACE RESEARCH",
    )

    canvas.drawRightString(
        width - 13 * mm,
        9 * mm,
        f"Page {document.page}",
    )

    canvas.drawString(
        13 * mm,
        9 * mm,
        "Academic research | Passive public-data analysis",
    )

    canvas.restoreState()


# ============================================================
# COVER PAGE
# ============================================================

story.append(Spacer(1, 25 * mm))

story.append(P(
    "PASSIVE OSINT-BASED",
    "ReportTitle",
))

story.append(P(
    "ATTACK SURFACE DISCOVERY",
    "ReportTitle",
))

story.append(P(
    "AND COMPARATIVE SECURITY ANALYSIS",
    "ReportTitle",
))

story.append(Spacer(1, 12 * mm))

story.append(P(
    "35 Selected Indian IT Companies",
    "ReportSubtitle",
))

story.append(Spacer(1, 10 * mm))

story.append(P(
    "Large vs Mid-sized Comparative Research",
    "ReportSubtitle",
))

story.append(Spacer(1, 25 * mm))

story.append(P(
    f"Report generated: {GENERATED_AT.strftime('%d %B %Y, %H:%M UTC')}",
    "ReportSubtitle",
))

story.append(Spacer(1, 10 * mm))

story.append(P(
    "Research approach: Passive OSINT, deterministic Python analysis, "
    "public Certificate Transparency data, DNS, RIPEstat, "
    "Shodan InternetDB, NVD, CISA KEV and FIRST EPSS.",
    "ReportSubtitle",
))


page()


# ============================================================
# 1. EXECUTIVE SUMMARY
# ============================================================

heading("1. Executive Summary")

section_intro(
    "This research examines the publicly observable attack surfaces of "
    "35 selected Indian IT companies. It applies passive OSINT collection "
    "and deterministic analysis to identify subdomains, DNS and IP "
    "infrastructure, routing information, indexed services, CVE-related "
    "observations, certificate metadata and selected security controls."
)

metric_table([
    ("Companies selected", company_count),
    ("Large companies", large_count),
    ("Mid-sized companies", mid_count),
    ("DNS/IP observations", f"{dns_count:,}"),
    ("ASN observations", f"{asn_count:,}"),
    ("Shodan observations", f"{shodan_count:,}"),
    ("Distinct inventoried IPs", f"{global_ip_count:,}"),
    ("Shared IPs in inventory", f"{shared_ip_count:,}"),
    ("IP-CVE observations", f"{cve_observations:,}"),
    ("Unique CVEs in correlation", f"{unique_cves:,}"),
    ("CISA KEV matches", kev_count),
    ("EPSS records", f"{len(epss):,}"),
    ("Certificate observations", f"{certificate_count:,}"),
    ("Companies without indexed CVEs", companies_without_cves),
])

body(
    "The outputs provide evidence-based research triage. "
    "A Shodan CPE or CVE observation is not proof of an installed "
    "vulnerable component, exploitability or compromise."
)

body("This report presents research observations and evidence-based security review priorities. It is not a penetration-test report or a certification of company security.")

page()


# ============================================================
# 2. OBJECTIVES AND SCOPE
# ============================================================

heading("2. Research Objectives and Scope")

subheading("Objectives")

for item in [
    "Discover publicly observable subdomains through Certificate Transparency sources.",
    "Resolve collected DNS names and identify associated IP addresses.",
    "Enrich global IP observations with public routing and ASN information.",
    "Examine Shodan InternetDB indexed ports, CPEs and CVE observations.",
    "Evaluate NVD CVE configuration criteria using observed CPE evidence.",
    "Enrich CVEs with CISA KEV and FIRST EPSS information.",
    "Compare Large and Mid-sized company groups descriptively.",
    "Assess certificate metadata and selected DNS/email security controls.",
    "Document collection limitations and evidence-based review priorities.",
]:
    body("- " + item)

subheading("Research Scope")

body(
    "The selected cohort contains 35 companies: 20 categorized as Large "
    "and 15 categorized as Mid-sized. The project uses public information "
    "and passive collection methods. No active vulnerability scanning, "
    "exploitation or intrusive testing is represented."
)

subheading("Attribution Limitation")

body(
    "Oracle Financial Services Software is retained in the cohort, "
    "but its parent domain oracle.com is not attributed to the subsidiary "
    "without separate supporting evidence."
)

page()


# ============================================================
# 3. METHODOLOGY
# ============================================================

heading("3. Research Methodology")

method_steps = [
    ("1. Cohort definition",
     "Select and classify 35 Indian IT companies using the research cohort and documented domain evidence."),

    ("2. Certificate Transparency discovery",
     "Collect available certificate-related subdomain observations from the selected CT sources."),

    ("3. DNS resolution",
     "Perform public DNS lookups for collected names and record A, AAAA and CNAME outcomes."),

    ("4. ASN enrichment",
     "Enrich global IP observations with RIPEstat routing and registration information."),

    ("5. Shodan InternetDB",
     "Retrieve indexed port, CPE and CVE observations without active port scanning."),

    ("6. NVD enrichment",
     "Retrieve CVE descriptions, CVSS information and configuration criteria."),

    ("7. Configuration correlation",
     "Compare observed CPE evidence with NVD configuration criteria and preserve match, manual-review, non-satisfied and no-match outcomes."),

    ("8. KEV and EPSS enrichment",
     "Join CVEs against CISA KEV membership and FIRST EPSS scores."),

    ("9. Risk prioritization",
     "Assign investigation priorities while keeping CVSS, KEV, EPSS and configuration evidence distinct."),

    ("10. Comparative analysis",
     "Compare descriptive company-level findings between the Large and Mid-sized groups."),
]

for title, description in method_steps:
    story.append(KeepTogether([
        P(title, "SubTitleCustom"),
        P(description),
    ]))


heading("4. System Architecture and Engineering Design")

body(
    "The platform uses a deterministic, modular pipeline. Each stage "
    "collects, enriches or evaluates public observations and stores "
    "structured outputs for subsequent analysis."
)

subheading("End-to-End Architecture")

body(
    "Company cohort and domain inventory -> Certificate Transparency "
    "discovery -> DNS resolution and IP inventory -> ASN and Shodan "
    "InternetDB enrichment -> NVD CVE enrichment -> CPE configuration "
    "correlation -> CISA KEV and FIRST EPSS enrichment -> Risk "
    "prioritization -> Comparative analysis -> CSV/JSON exports, "
    "company profiles, PDF report and Streamlit dashboard."
)

subheading("Module and File Responsibilities")

architecture = pd.DataFrame([
    ("Domain inventory", "src/collection/domain_inventory.py",
     "Maintains the selected company and official-domain inventory."),
    ("CT discovery", "src/collection/ct_subdomain_discovery.py; src/collection/ctlogs_subdomain_discovery.py",
     "Collects certificate-transparency subdomain observations."),
    ("DNS/IP enrichment", "src/collection/dns_ip_enrichment.py",
     "Resolves discovered names and records DNS/IP observations."),
    ("ASN enrichment", "src/collection/asn_enrichment.py",
     "Adds RIPEstat routing and registration context."),
    ("Shodan InternetDB", "src/collection/shodan_internetdb.py",
     "Retrieves indexed port, CPE and CVE observations."),
    ("CVE extraction/enrichment", "src/collection/shodan_cve_extraction.py; src/collection/nvd_cve_enrichment.py",
     "Builds the CVE inventory and enriches it with NVD data."),
    ("CVE correlation", "src/correlation/ip_cve_correlation.py",
     "Evaluates observed CPE evidence against NVD configuration criteria."),
    ("KEV/EPSS enrichment", "src/collection/cisa_kev_enrichment.py; src/collection/epss_enrichment.py",
     "Adds CISA KEV and FIRST EPSS context."),
    ("Risk prioritization", "scripts/analysis/build_risk_prioritization.py",
     "Assigns evidence-based investigation priority labels."),
    ("Research exports", "scripts/reports/generate_research_exports.py",
     "Produces CSV/JSON exports and company-specific profiles."),
    ("PDF report", "scripts/reports/generate_security_assessment_pdf.py",
     "Generates the consolidated technical assessment."),
    ("Dashboard", "dashboard/app.py; dashboard/advanced_pages.py",
     "Presents metrics, observations and analysis through Streamlit."),
], columns=["Subsystem", "Implementation file(s)", "Responsibility"])

add_table(architecture, max_rows=20, font_size=6.2)

body(
    "The separation of collection, enrichment and analysis preserves "
    "the distinction between raw observations and derived assessments. "
    "Shodan results are indexed observations, and configuration matches "
    "are candidates for review, not confirmation of exploitable vulnerabilities."
)

page()

# ============================================================
# 5. COHORT AND COLLECTION COVERAGE
# ============================================================

heading("5. Company Cohort and Collection Coverage")

if not cohort.empty:
    company_columns = [
        column for column in [
            "company_id",
            "current_legal_name",
            "official_domain",
            "size_category",
            "domain_relationship",
        ]
        if column in cohort.columns
    ]

    add_table(
        cohort[company_columns].sort_values("company_id"),
        max_rows=40,
    )

subheading("Collection Coverage")

if not coverage.empty:
    coverage = coverage.sort_values("company_id")

    coverage_identity_columns = [
        "company_id", "current_legal_name", "size_category",
        "certspotter_status", "ctlogs_status",
        "domain_attribution_status", "shodan_coverage_status",
    ]

    coverage_metric_columns = [
        "company_id", "combined_unique_dns_names",
        "dns_observations", "dns_successful_records",
        "asn_ip_associations", "shodan_ip_associations",
        "shodan_successful_responses", "shodan_no_data_responses",
    ]

    add_table(
        coverage[[c for c in coverage_identity_columns if c in coverage.columns]],
        max_rows=35,
        font_size=5.8,
    )

    subheading("Collection Counts by Company")
    add_table(
        coverage[[c for c in coverage_metric_columns if c in coverage.columns]],
        max_rows=35,
        font_size=5.8,
    )

if not ct_coverage.empty:
    subheading("Certificate Transparency Coverage")
    add_table(
        ct_coverage,
        max_rows=35,
    )

body(
    "Coverage is source-specific. Rate limits, API page limits, "
    "history windows and DNS resolution outcomes affect the available "
    "observations. Missing records must not be interpreted as zero exposure."
)

page()


# ============================================================
# 5. DNS AND INFRASTRUCTURE FINDINGS
# ============================================================

heading("6. DNS and Infrastructure Findings")

metric_table([
    ("Raw DNS/IP observations", f"{dns_count:,}"),
    ("ASN observations", f"{asn_count:,}"),
    ("Inventoried IPs", f"{global_ip_count:,}"),
    ("Shared IPs", f"{shared_ip_count:,}"),
    ("DNS security company summaries", len(dns_summary)),
])

subheading("DNS Security Assessment")

if not dns_summary.empty:
    add_table(dns_summary, max_rows=35)

subheading("CNAME Target Assessment")

if not cname.empty and "assessment" in cname.columns:
    cname_counts = (
        cname["assessment"]
        .value_counts()
        .rename_axis("Assessment")
        .reset_index(name="Observations")
    )

    add_table(cname_counts)

    body(
        "Potential dangling targets are DNS-only candidates requiring "
        "manual review. They do not establish a confirmed takeover."
    )

subheading("Shared IP Analysis")

if not shared_summary.empty:
    add_table(shared_summary)

elif not shared.empty:
    add_table(
        shared[
            [
                column for column in [
                    "ip_address",
                    "associated_company_count",
                    "attribution_category",
                ]
                if column in shared.columns
            ]
        ].head(20)
    )

page()


# ============================================================
# 6. CVE AND SEVERITY ANALYSIS
# ============================================================

heading("7. CVE and Severity Analysis")

metric_table([
    ("IP-CVE observations", f"{cve_observations:,}"),
    ("Unique CVEs in correlation", f"{unique_cves:,}"),
    ("Unique CVE-linked IPs", f"{unique_cve_ips:,}"),
    ("Configuration-match candidates", config_candidates),
    ("Manual-review observations", manual_reviews),
    ("Configurations not satisfied", not_satisfied),
    ("No-match observations", no_matches),
])

subheading("Evidence Status Distribution")

if not correlation.empty and "evidence_status" in correlation.columns:
    evidence_counts = (
        correlation["evidence_status"]
        .value_counts()
        .rename_axis("Evidence status")
        .reset_index(name="Observations")
    )
    add_table(evidence_counts)

subheading("Severity Distribution")

if not correlation.empty and "severity" in correlation.columns:
    severity_counts = (
        correlation["severity"]
        .value_counts()
        .rename_axis("Severity")
        .reset_index(name="IP-CVE observations")
    )
    add_table(severity_counts)

body(
    "Configuration-match candidates are not confirmed vulnerabilities. "
    "Observed CPEs may be incomplete, stale or associated with shared "
    "hosting infrastructure. Additional asset, version and environment "
    "verification is required."
)

page()


# ============================================================
# 7. CISA KEV AND FIRST EPSS
# ============================================================

heading("8. CISA KEV and FIRST EPSS Enrichment")

metric_table([
    ("CVEs enriched through KEV dataset", len(kev)),
    ("CISA KEV matches", kev_count),
    ("EPSS records", len(epss)),
    ("Mean EPSS score",
     f"{epss_mean:.4f}" if pd.notna(epss_mean) else "N/A"),
    ("Maximum EPSS score",
     f"{epss_max:.5f}" if pd.notna(epss_max) else "N/A"),
    ("EPSS records >= 0.50", high_epss_count),
])

subheading("CISA KEV Matches")

if not kev.empty and "is_kev" in kev.columns:
    kev_matches = kev[boolean_true(kev["is_kev"])]

    add_table(
        kev_matches,
        columns=[
            "cve_id",
            "vendor_project",
            "product",
            "date_added",
            "due_date",
            "known_ransomware_campaign_use",
        ],
        max_rows=30,
    )

subheading("Highest EPSS Scores")

if not epss.empty and "epss_score" in epss.columns:
    top_epss = epss.copy()
    top_epss["epss_score"] = num(top_epss, "epss_score")

    add_table(
        top_epss.sort_values(
            "epss_score",
            ascending=False,
        ),
        columns=[
            "cve_id",
            "epss_score",
            "epss_percentile",
            "epss_status",
        ],
        max_rows=15,
    )

body(
    "CISA KEV membership represents a known-exploitation signal at the "
    "CVE level. EPSS estimates exploitation probability over the next "
    "30 days. Neither signal establishes exploitation of a company asset."
)

page()


# ============================================================
# 8. RISK PRIORITIZATION
# ============================================================

heading("9. Evidence-Based Risk Prioritization")

metric_table([
    ("P1 - KEV configuration candidates", risk_p1),
    ("P2 - High EPSS configuration candidates", risk_p2),
    ("P3 - Other configuration candidates", risk_p3),
    ("P4 - Manual review", risk_p4),
    ("P5 - No current configuration match", risk_p5),
    ("Companies without indexed CVEs", companies_without_cves),
])

subheading("IP-CVE Review Priority Distribution")

if not ip_risk.empty and "ip_cve_review_priority" in ip_risk.columns:
    priority_counts = (
        ip_risk["ip_cve_review_priority"]
        .value_counts()
        .rename_axis("Review priority")
        .reset_index(name="Observations")
    )

    add_table(priority_counts)

subheading("Company-Level Review Priorities")

if not company_risk.empty:
    company_columns = [
        column for column in [
            "company_id",
            "current_legal_name",
            "size_category",
            "data_status",
            "company_review_priority",
            "ip_cve_observations",
            "unique_cves_observed",
            "kev_configuration_match_observations",
            "high_epss_configuration_candidate_observations",
        ]
        if column in company_risk.columns
    ]

    add_table(
        company_risk[company_columns].sort_values(
            "company_review_priority"
        ),
        max_rows=40,
    )

body(
    "P1 to P5 are research investigation priorities, not confirmed "
    "vulnerability ratings. They are based on the observed evidence "
    "classification and associated CVE-level signals. Companies with "
    "no indexed CVE observations are explicitly identified rather "
    "than assigned a low-risk rating."
)

page()


# ============================================================
# 9. LARGE VS MID-SIZED COMPARISON
# ============================================================

heading("10. Large vs Mid-Sized Comparative Analysis")

if not company_risk.empty and "size_category" in company_risk.columns:

    numeric_candidates = [
        "ip_cve_observations",
        "unique_cves_observed",
        "unique_ips_observed",
        "configuration_match_candidate_observations",
        "kev_configuration_match_observations",
        "high_epss_configuration_candidate_observations",
        "manual_review_observations",
        "critical_candidate_observations",
        "high_candidate_observations",
    ]

    usable = [
        column for column in numeric_candidates
        if column in company_risk.columns
    ]

    if usable:
        group = company_risk.copy()

        for column in usable:
            group[column] = pd.to_numeric(
                group[column],
                errors="coerce",
            )

        comparison_df = group.groupby("size_category", dropna=False)[usable].agg(["sum", "mean"])
        comparison_df.columns = [f"{column} {stat}" for column, stat in comparison_df.columns]
        comparison_df = comparison_df.reset_index().rename(columns={"size_category": "Size category"})
        add_table(comparison_df, font_size=6)

if not comparative.empty:
    subheading("Existing Comparative Findings")
    add_table(comparative, max_rows=20)

if not comparison.empty:
    subheading("Company Comparison Dataset")
    selected = [
        column for column in [
            "company_id",
            "company_name",
            "size_category",
            "reported_revenue",
            "total_dns_observations",
            "global_ip_count",
            "cve_observation_count",
        ]
        if column in comparison.columns
    ]

    if selected:
        add_table(comparison[selected], max_rows=35)

body(
    "This comparison is descriptive. Group totals and averages may "
    "include company-level associations with the same underlying "
    "infrastructure or CVEs. Differences do not establish causation "
    "or imply that company size causes security exposure."
)



# ============================================================
# 10. CERTIFICATE METADATA
# ============================================================

heading("11. Certificate Metadata Analysis")

metric_table([
    ("Certificate-list observations", certificate_count),
    ("Companies represented", cert_companies),
    ("Companies with SUCCESS status", cert_success),
    ("Full certificate details collected", int(cert_details)),
])

if not cert_status.empty:
    subheading("Certificate Collection Status")

    add_table(
        cert_status,
        columns=[
            "company_id",
            "company_name",
            "collection_status",
            "pages_collected",
            "certificates_collected",
            "details_collected",
            "error",
        ],
        max_rows=40,
    )

if not certificates.empty:
    subheading("Top Certificate Issuers")

    if "issuer" in certificates.columns:
        issuers = (
            certificates["issuer"]
            .value_counts()
            .head(10)
            .rename_axis("Issuer")
            .reset_index(name="Observations")
        )
        add_table(issuers)

    subheading("Public Key Algorithms")

    if "key_algo" in certificates.columns:
        algorithms = (
            certificates["key_algo"]
            .value_counts()
            .rename_axis("Key algorithm")
            .reset_index(name="Observations")
        )
        add_table(algorithms)

body(
    "The present dataset contains certificate-list metadata. Full "
    "certificate details and comprehensive SAN extraction remain "
    "pending. Collection coverage is incomplete; the current "
    "observations must not be treated as a complete certificate inventory."
)

page()


# ============================================================
# 11. RESEARCH RISK REGISTER
# ============================================================

heading("12. Research Risk Register")

if not risk_register.empty:
    add_table(
        risk_register,
        columns=[
            "risk_id",
            "risk_category",
            "risk_description",
            "evidence_or_observation",
            "impact_on_research",
            "mitigation_or_handling",
            "priority",
        ],
        max_rows=30,
        font_size=6,
    )

body(
    "The research risk register captures methodological and attribution "
    "limitations, including CVE applicability, shared infrastructure, "
    "CT coverage, Shodan coverage, domain attribution, DNS resolution "
    "and CPE identification."
)

page()


# ============================================================
# 12. FRAMEWORK MAPPING
# ============================================================

heading("13. Security Framework Mapping")

if not framework.empty:
    add_table(
        framework,
        max_rows=35,
        font_size=6.5,
    )

body(
    "Framework references provide thematic research mappings. "
    "They do not establish compliance, certification, control "
    "implementation or audit assurance for any selected company."
)

page()


# ============================================================
# 14. ENGINEERING VALIDATION AND REPRODUCIBILITY
# ============================================================

heading("14. Engineering Validation and Reproducibility")

body(
    "Validation is organized around syntax integrity, automated tests, "
    "dependency consistency, project-wide compilation and source-control "
    "whitespace checks. These checks help identify implementation errors "
    "and improve repeatability; they do not independently validate the "
    "accuracy or completeness of third-party OSINT observations."
)

subheading("Validation Procedures")

validation = pd.DataFrame([
    ("Python syntax", "python -m py_compile",
     "Checks syntax of individual Python modules."),
    ("Automated tests", "python -m pytest tests -v",
     "Executes the available project test suite."),
    ("Project compilation", "python -m compileall -q dashboard src tests scripts run_complete_pipeline.py",
     "Checks Python source compilation across project components."),
    ("Dependency consistency", "python -m pip check",
     "Checks installed package dependency compatibility."),
    ("Source change hygiene", "git diff --check",
     "Checks patch whitespace errors in tracked changes."),
], columns=["Validation area", "Command", "Purpose"])

add_table(validation, max_rows=10, font_size=6.5)

subheading("Reproducibility and Evidence Handling")

body(
    "The research pipeline stores collection outputs and derived datasets "
    "in structured CSV and JSON formats. Company profiles preserve "
    "company-linked observations, while the consolidated report summarizes "
    "cohort-level findings. Collection status and source limitations must "
    "be considered when reproducing or interpreting results."
)

body(
    "Automated validation checks assess software execution and data "
    "processing integrity. They do not establish that an indexed service "
    "is currently exposed, that a CVE is exploitable, or that a company "
    "has been compromised."
)

page()


# ============================================================
# 15. LIMITATIONS AND ETHICAL CONSIDERATIONS
# ============================================================

heading("15. Limitations and Ethical Considerations")

limitations = [
    "Certificate Transparency sources may have limited history, pagination limits or rate limits.",
    "DNS records represent current public resolution outcomes; historical CT names may no longer resolve.",
    "RIPEstat data describes public routing and registration associations, not definitive organizational ownership.",
    "Shodan InternetDB reflects indexed observations and may not represent current live asset state.",
    "CPE observations do not independently establish software installation or ownership.",
    "NVD configuration-match candidates require further version and environment verification.",
    "CISA KEV and FIRST EPSS are CVE-level signals, not proof of company compromise.",
    "Cloud, CDN and shared hosting services may complicate IP and asset attribution.",
    "OFSS parent-domain observations are excluded unless subsidiary attribution is independently supported.",
    "No active vulnerability scanning, exploitation or intrusive testing was performed.",
    "Missing data must not be interpreted as zero exposure.",
]

for item in limitations:
    body("- " + item)

subheading("Ethical Scope")

body(
    "The project relies on public information and passive collection. "
    "It is intended for academic comparative research and defensive "
    "security assessment. The results should not be presented as "
    "confirmed vulnerabilities without independent validation."
)

page()


# ============================================================
# 14. CONCLUSION
# ============================================================

heading("16. Conclusion")

body(
    "This study provides a reproducible passive OSINT-based approach "
    "to discovering and comparing publicly observable attack-surface "
    "information across 35 selected Indian IT companies."
)

body(
    "The analysis combines Certificate Transparency discovery, "
    "DNS and IP enrichment, public routing information, indexed "
    "Shodan observations, NVD configuration evaluation, CISA KEV, "
    "FIRST EPSS, certificate metadata and selected DNS/email security "
    "assessments."
)

body(
    "The Large vs Mid-sized analysis supports descriptive comparison "
    "of the available observations. Interpretation must account for "
    "collection coverage, company attribution, infrastructure sharing "
    "and the difference between an indexed configuration candidate "
    "and a confirmed vulnerability."
)

body(
    "The outputs are intended to support further security review, "
    "research reproducibility and better understanding of publicly "
    "observable attack surfaces."
)

story.append(Spacer(1, 15))

story.append(P(
    "END OF REPORT",
    "ReportSubtitle",
))


# ============================================================
# GENERATE PDF
# ============================================================

print("=" * 65)
print("GENERATING SECURITY ASSESSMENT PDF")
print("=" * 65)

doc.build(
    story,
    onFirstPage=page_decor,
    onLaterPages=page_decor,
)

METRICS_OUTPUT.write_text(
    json.dumps(
        METRICS,
        indent=2,
        ensure_ascii=False,
    ),
    encoding="utf-8",
)

if not OUTPUT.exists() or OUTPUT.stat().st_size == 0:
    raise RuntimeError("PDF generation failed or produced an empty file.")

print("\nPDF REPORT GENERATED SUCCESSFULLY")
print("Output:", OUTPUT)
print("Size:", f"{OUTPUT.stat().st_size:,}", "bytes")
print("Metrics:", METRICS_OUTPUT)
print("Companies:", company_count)
print("IP-CVE observations:", cve_observations)
print("Unique CVEs:", unique_cves)
print("Certificate observations:", certificate_count)
print("Report sections: 16")
print("\nGeneration status: PASSED")
