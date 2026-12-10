
from pathlib import Path
from datetime import datetime, timezone
import json
import re

import pandas as pd
from docx import Document
from docx.shared import Inches as DocInches, Pt as DocPt, RGBColor as DocRGB
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
REPORTS = ROOT / "reports"

REPORTS.mkdir(exist_ok=True)

DOCX_OUTPUT = REPORTS / "Final_Academic_Project_Report.docx"
PPTX_OUTPUT = REPORTS / "Passive_OSINT_Research_Presentation_12_Slides.pptx"
METRICS_OUTPUT = REPORTS / "academic_deliverables_metrics.json"

GENERATED_AT = datetime.now(timezone.utc)

PROJECT_TITLE = (
    "Passive OSINT-Based Attack Surface Discovery and "
    "Comparative Security Analysis of 35 Indian IT Companies"
)

COLLEGE = "B V Raju Institute of Technology, Hyderabad"
DEPARTMENT = "Department of Computer Science and Engineering"

# Editable fields: complete these before formal submission.
STUDENT_DETAILS = "[Student Name(s) and Roll Number(s)]"
GUIDE_DETAILS = "[Project Guide Name and Designation]"
ACADEMIC_YEAR = "2026-2027"


# ============================================================
# LOAD PROJECT DATASETS
# ============================================================

def load_csv(folder, filename):
    path = folder / filename

    if not path.exists():
        print("Optional dataset unavailable:", filename)
        return pd.DataFrame()

    try:
        return pd.read_csv(path, low_memory=False)
    except Exception as error:
        print("Could not read:", filename, "|", error)
        return pd.DataFrame()


FILES = {
    "cohort": ("processed", "final_cohort.csv"),
    "comparison": ("processed", "company_comparison.csv"),
    "comparative": ("processed", "comparative_findings.csv"),
    "coverage": ("processed", "collection_coverage.csv"),
    "ct_coverage": ("processed", "combined_ct_coverage.csv"),
    "dns_summary": ("processed", "dns_security_company_summary.csv"),
    "cname": ("processed", "cname_target_assessment.csv"),
    "certificate_status": ("processed", "certificate_collection_status.csv"),
    "certificates": ("raw", "certificate_metadata_observations.csv"),
    "correlation": ("processed", "ip_cve_correlation.csv"),
    "ip_risk": ("processed", "ip_cve_risk_prioritization.csv"),
    "company_risk": ("processed", "company_risk_prioritization.csv"),
    "kev": ("processed", "cisa_kev_enrichment.csv"),
    "epss": ("processed", "epss_enrichment.csv"),
    "nvd": ("processed", "nvd_cve_details.csv"),
    "shared": ("processed", "shared_ip_inventory.csv"),
    "shared_summary": ("processed", "shared_ip_summary.csv"),
    "risk_register": ("processed", "risk_register.csv"),
    "framework": ("processed", "framework_mapping.csv"),
    "shodan": ("raw", "shodan_internetdb_observations.csv"),
    "dns_raw": ("raw", "dns_ip_observations.csv"),
    "asn_raw": ("raw", "ip_asn_observations.csv"),
    "ctlogs": ("raw", "ctlogs_subdomains.csv"),
    "ct_old": ("raw", "ct_subdomains.csv"),
    "dns_security_raw": ("raw", "dns_security_observations.csv"),
}

D = {}

for key, (source, filename) in FILES.items():
    folder = DATA if source == "processed" else RAW
    D[key] = load_csv(folder, filename)


# ============================================================
# DATA HELPERS
# ============================================================

def numeric(df, column):
    if df.empty or column not in df.columns:
        return pd.Series(dtype=float)

    return pd.to_numeric(df[column], errors="coerce")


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


def true_mask(series):
    return series.astype(str).str.strip().str.lower().isin(
        ["true", "1", "yes"]
    )


def fmt(value):
    if value is None:
        return "N/A"

    try:
        if pd.isna(value):
            return "N/A"
    except (TypeError, ValueError):
        pass

    if isinstance(value, (int,)):
        return f"{value:,}"

    if isinstance(value, float):
        return f"{value:,.2f}"

    return str(value)


def short(value, limit=75):
    value = fmt(value).replace("\n", " ").strip()

    if len(value) > limit:
        return value[:limit - 3] + "..."

    return value


def find_column(df, candidates):
    for column in candidates:
        if column in df.columns:
            return column
    return None


def metric_dict():
    cohort = D["cohort"]
    correlation = D["correlation"]
    risk = D["ip_risk"]
    epss = D["epss"]
    kev = D["kev"]
    cert = D["certificates"]
    cert_status = D["certificate_status"]
    cname = D["cname"]
    shared = D["shared"]

    sizes = (
        cohort["size_category"].astype(str).str.lower()
        if not cohort.empty and "size_category" in cohort.columns
        else pd.Series(dtype=str)
    )

    result = {
        "generated_at_utc": GENERATED_AT.isoformat(),
        "companies": len(cohort),
        "large_companies": int(sizes.str.contains("large").sum()),
        "mid_sized_companies": int(sizes.str.contains("mid").sum()),
        "ctlogs_subdomain_rows": len(D["ctlogs"]),
        "other_ct_subdomain_rows": len(D["ct_old"]),
        "dns_observations": len(D["dns_raw"]),
        "asn_observations": len(D["asn_raw"]),
        "shodan_observations": len(D["shodan"]),
        "inventoried_ips": unique_count(shared, "ip_address"),
        "shared_ips": (
            int((numeric(shared, "associated_company_count") > 1).sum())
            if not shared.empty else 0
        ),
        "ip_cve_observations": len(correlation),
        "unique_cves_in_correlation": unique_count(correlation, "cve_id"),
        "unique_cve_linked_ips": unique_count(correlation, "ip_address"),
        "configuration_candidates": count_equal(
            correlation, "evidence_status",
            "CONFIGURATION_MATCH_CANDIDATE"
        ),
        "manual_reviews": count_equal(
            correlation, "evidence_status", "NEEDS_MANUAL_REVIEW"
        ),
        "configurations_not_satisfied": count_equal(
            correlation, "evidence_status",
            "CONFIGURATION_NOT_SATISFIED"
        ),
        "no_match": count_equal(
            correlation, "evidence_status", "NO_MATCH"
        ),
        "kev_matches": (
            int(true_mask(kev["is_kev"]).sum())
            if not kev.empty and "is_kev" in kev.columns else 0
        ),
        "epss_records": len(epss),
        "epss_mean": (
            float(numeric(epss, "epss_score").mean())
            if not epss.empty and numeric(epss, "epss_score").notna().any()
            else None
        ),
        "epss_max": (
            float(numeric(epss, "epss_score").max())
            if not epss.empty and numeric(epss, "epss_score").notna().any()
            else None
        ),
        "high_epss_records": (
            int((numeric(epss, "epss_score") >= 0.50).sum())
            if not epss.empty else 0
        ),
        "certificate_observations": len(cert),
        "certificate_companies_represented": unique_count(cert, "company_id"),
        "certificate_successful_companies": count_equal(
            cert_status, "collection_status", "SUCCESS"
        ),
        "certificate_details_collected": (
            int(numeric(cert_status, "details_collected").fillna(0).sum())
            if not cert_status.empty else 0
        ),
        "cname_observations": len(cname),
        "companies_without_indexed_cves": count_equal(
            D["company_risk"], "data_status",
            "NO_INDEXED_CVE_OBSERVATIONS"
        ),
        "risk_p1": count_equal(
            risk, "ip_cve_review_priority", "P1_KEV_CANDIDATE"
        ),
        "risk_p2": count_equal(
            risk, "ip_cve_review_priority", "P2_HIGH_EPSS_CANDIDATE"
        ),
        "risk_p3": count_equal(
            risk, "ip_cve_review_priority", "P3_CONFIGURATION_CANDIDATE"
        ),
        "risk_p4": count_equal(
            risk, "ip_cve_review_priority", "P4_MANUAL_REVIEW"
        ),
        "risk_p5": count_equal(
            risk, "ip_cve_review_priority",
            "P5_NO_CURRENT_CONFIGURATION_MATCH"
        ),
    }

    if not D["correlation"].empty and "severity" in correlation.columns:
        result["severity_counts"] = {
            str(k): int(v)
            for k, v in correlation["severity"].value_counts(
                dropna=False
            ).items()
        }
    else:
        result["severity_counts"] = {}

    if not D["correlation"].empty and "evidence_status" in correlation.columns:
        result["evidence_counts"] = {
            str(k): int(v)
            for k, v in correlation["evidence_status"].value_counts(
                dropna=False
            ).items()
        }
    else:
        result["evidence_counts"] = {}

    return result


M = metric_dict()


# ============================================================
# COMMON COMPARATIVE TABLE
# ============================================================

def build_group_comparison():
    df = D["company_risk"].copy()

    if df.empty or "size_category" not in df.columns:
        return pd.DataFrame()

    columns = [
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

    columns = [c for c in columns if c in df.columns]

    if not columns:
        return pd.DataFrame()

    for column in columns:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    agg = df.groupby("size_category")[columns].agg(["sum", "mean"])
    agg.columns = [f"{a} {b}" for a, b in agg.columns]
    return agg.reset_index()


GROUP_COMPARISON = build_group_comparison()


# ============================================================
# DOCX HELPERS
# ============================================================

def shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def set_cell_text(cell, value, bold=False, color=None, size=8):
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = DocPt(1)
    run = paragraph.add_run(short(value, 130))
    run.bold = bold
    run.font.name = "Arial"
    run.font.size = DocPt(size)

    if color:
        run.font.color.rgb = DocRGB(*color)

    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def repeat_table_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def doc_table(doc, headers, rows, font_size=8):
    if not headers:
        return

    table = doc.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    repeat_table_header(table.rows[0])

    for i, header in enumerate(headers):
        set_cell_text(
            table.rows[0].cells[i],
            header,
            bold=True,
            color=(255, 255, 255),
            size=font_size,
        )
        shade_cell(table.rows[0].cells[i], "17365D")

    for row_data in rows:
        cells = table.add_row().cells

        for i, value in enumerate(row_data):
            set_cell_text(cells[i], value, size=font_size)

        if len(table.rows) % 2 == 0:
            for cell in cells:
                shade_cell(cell, "F0F4F8")

    doc.add_paragraph()
    return table


def df_table(doc, df, columns=None, max_rows=40, font_size=7):
    if df.empty:
        doc.add_paragraph("No records available in this dataset.")
        return

    view = df.copy()

    if columns:
        columns = [c for c in columns if c in view.columns]
        view = view[columns]

    if view.empty:
        doc.add_paragraph("No applicable columns available.")
        return

    rows = []

    for _, row in view.head(max_rows).iterrows():
        rows.append([short(value, 90) for value in row.tolist()])

    doc_table(
        doc,
        list(view.columns),
        rows,
        font_size=font_size,
    )


def doc_heading(doc, text, level=1):
    p = doc.add_heading(text, level=level)
    p.paragraph_format.keep_with_next = True
    return p


def doc_para(doc, text, bold_prefix=None):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = DocPt(6)
    p.paragraph_format.line_spacing = 1.12

    if bold_prefix and text.startswith(bold_prefix):
        p.add_run(bold_prefix).bold = True
        p.add_run(text[len(bold_prefix):])
    else:
        p.add_run(str(text))

    return p


def doc_bullets(doc, items):
    for item in items:
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.space_after = DocPt(3)
        p.add_run(str(item))


def doc_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run("Page ")
    fld_char1 = OxmlElement("w:fldChar")
    fld_char1.set(qn("w:fldCharType"), "begin")

    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "

    fld_char2 = OxmlElement("w:fldChar")
    fld_char2.set(qn("w:fldCharType"), "end")

    run._r.append(fld_char1)
    run._r.append(instr)
    run._r.append(fld_char2)


def new_doc():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = DocInches(0.72)
    section.bottom_margin = DocInches(0.65)
    section.left_margin = DocInches(0.8)
    section.right_margin = DocInches(0.8)

    normal = doc.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = DocPt(9.5)
    normal.paragraph_format.space_after = DocPt(5)

    for style_name, size, color in [
        ("Title", 26, (23, 54, 93)),
        ("Heading 1", 16, (23, 54, 93)),
        ("Heading 2", 12, (36, 82, 122)),
        ("Heading 3", 10, (60, 80, 100)),
    ]:
        style = doc.styles[style_name]
        style.font.name = "Arial"
        style.font.size = DocPt(size)
        style.font.bold = True
        style.font.color.rgb = DocRGB(*color)

    header = section.header.paragraphs[0]
    header.text = (
        "PASSIVE OSINT ATTACK SURFACE DISCOVERY | ACADEMIC PROJECT"
    )
    header.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in header.runs:
        run.font.size = DocPt(7)
        run.font.color.rgb = DocRGB(90, 105, 120)

    footer = section.footer.paragraphs[0]
    doc_page_number(footer)

    return doc


def make_academic_report():
    doc = new_doc()

    # ---------------- COVER ----------------
    for _ in range(2):
        doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(COLLEGE)
    r.bold = True
    r.font.size = DocPt(16)
    r.font.color.rgb = DocRGB(23, 54, 93)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(DEPARTMENT)
    r.font.size = DocPt(12)

    for _ in range(2):
        doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("FINAL ACADEMIC PROJECT REPORT")
    r.bold = True
    r.font.size = DocPt(16)

    doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(PROJECT_TITLE)
    r.bold = True
    r.font.size = DocPt(21)
    r.font.color.rgb = DocRGB(23, 54, 93)

    doc.add_paragraph()

    for label, value in [
        ("Submitted by", STUDENT_DETAILS),
        ("Project guide", GUIDE_DETAILS),
        ("Academic year", ACADEMIC_YEAR),
    ]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run(label + ": ").bold = True
        p.add_run(value)

    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(
        f"Report generated: {GENERATED_AT.strftime('%d %B %Y')}"
    )

    doc.add_page_break()

    # ---------------- DECLARATION ----------------
    doc_heading(doc, "Declaration", 1)
    doc_para(
        doc,
        "I/We declare that this project report titled "
        f"'{PROJECT_TITLE}' is prepared as an academic research document. "
        "The final submitted version should be reviewed, verified and "
        "approved by the student(s) and project guide."
    )
    doc_para(
        doc,
        "Student signature(s): ______________________________"
    )
    doc_para(
        doc,
        "Project guide signature: ___________________________"
    )
    doc_para(
        doc,
        "Date: __________________"
    )

    doc.add_page_break()

    # ---------------- ABSTRACT ----------------
    doc_heading(doc, "Abstract", 1)
    doc_para(
        doc,
        "This project presents a passive Open-Source Intelligence (OSINT) "
        "approach for discovering and comparing publicly observable attack "
        "surface information across 35 selected Indian IT companies. "
        "The cohort consists of 20 Large and 15 Mid-sized companies. "
        "The research combines Certificate Transparency discovery, "
        "DNS resolution, IP enrichment, RIPEstat routing information, "
        "Shodan InternetDB observations, National Vulnerability Database "
        "(NVD) CVE enrichment, CISA Known Exploited Vulnerabilities (KEV) "
        "membership and FIRST Exploit Prediction Scoring System (EPSS) "
        "scores."
    )
    doc_para(
        doc,
        f"The current processed correlation dataset contains "
        f"{M['ip_cve_observations']:,} IP-CVE observations and "
        f"{M['unique_cves_in_correlation']:,} unique CVEs. "
        f"It includes {M['configuration_candidates']:,} configuration-match "
        f"candidates, {M['manual_reviews']:,} manual-review records, "
        f"{M['configurations_not_satisfied']:,} configurations not satisfied "
        f"and {M['no_match']:,} no-match observations. "
        f"The EPSS dataset contains {M['epss_records']:,} CVE records. "
        f"The certificate-list dataset contains "
        f"{M['certificate_observations']:,} observations."
    )
    doc_para(
        doc,
        "The analysis uses deterministic Python processing and separates "
        "CVSS severity, KEV membership, EPSS probability and configuration "
        "evidence. Results are intended for research triage and comparative "
        "analysis. Indexed CPE or CVE observations are not treated as "
        "confirmation of exploitable vulnerabilities or compromise."
    )

    doc_heading(doc, "Keywords", 2)
    doc_para(
        doc,
        "Passive OSINT, attack surface discovery, Certificate Transparency, "
        "DNS, RIPEstat, Shodan InternetDB, NVD, CVE, CVSS, CISA KEV, EPSS, "
        "Indian IT companies, comparative security analysis."
    )

    doc.add_page_break()

    # ---------------- CONTENTS ----------------
    doc_heading(doc, "Contents", 1)
    contents = [
        "1. Introduction",
        "2. Problem Statement, Objectives and Scope",
        "3. Research Design and Methodology",
        "4. Data Sources and Collection Coverage",
        "5. DNS and Infrastructure Analysis",
        "6. CVE, CVSS and Configuration Evidence Analysis",
        "7. CISA KEV and FIRST EPSS Enrichment",
        "8. Risk Prioritization and Company-Level Findings",
        "9. Large vs Mid-sized Comparative Analysis",
        "10. Certificate Metadata Analysis",
        "11. Research Risk Register and Framework Mapping",
        "12. Ethical Considerations, Limitations and Threats to Validity",
        "13. Conclusion and Future Work",
        "References",
        "Appendix A. Cohort and Company-Level Summary",
        "Appendix B. Reproducibility and Project Outputs",
    ]
    doc_bullets(doc, contents)
    doc_para(
        doc,
        "Note: Update page references after final formatting if your "
        "institution requires a page-numbered table of contents."
    )

    doc.add_page_break()

    # ---------------- 1 INTRODUCTION ----------------
    doc_heading(doc, "1. Introduction", 1)

    doc_para(
        doc,
        "Organizations expose digital infrastructure through domains, "
        "subdomains, IP addresses, cloud services, web applications, "
        "certificates and publicly indexed service information. These "
        "externally visible assets form part of an organization's attack "
        "surface. Understanding this surface is a useful first step in "
        "defensive security assessment."
    )
    doc_para(
        doc,
        "Open-Source Intelligence (OSINT) provides methods to collect and "
        "analyze publicly available information. In cybersecurity research, "
        "passive OSINT can help identify domain relationships, DNS records, "
        "routing associations, certificate metadata and indexed technology "
        "observations without conducting intrusive tests."
    )
    doc_para(
        doc,
        "This project applies a consistent passive collection and analysis "
        "workflow to a selected cohort of Indian IT companies. It also "
        "compares descriptive findings between Large and Mid-sized groups. "
        "The purpose is to examine the publicly observable data and its "
        "limitations, not to issue definitive security ratings."
    )

    doc_heading(doc, "1.1 Motivation", 2)
    doc_para(
        doc,
        "A company may have a complex external footprint involving legacy "
        "subdomains, cloud infrastructure, web services and third-party "
        "platforms. Public datasets can provide partial visibility into "
        "these assets. Combining multiple passive sources can improve "
        "coverage, while explicit evidence labels help reduce overstatement."
    )

    doc_heading(doc, "1.2 Research Questions", 2)
    doc_bullets(doc, [
        "What publicly observable domain, DNS, IP and certificate information is available for the selected companies?",
        "What indexed ports, CPEs and CVE observations are associated with the collected IP addresses?",
        "How do NVD configuration criteria compare with observed CPE evidence?",
        "How do KEV membership and EPSS scores supplement CVSS and configuration evidence?",
        "What descriptive differences are observed between Large and Mid-sized companies?",
        "What collection and attribution limitations affect interpretation?",
    ])

    doc.add_page_break()

    # ---------------- 2 OBJECTIVES / SCOPE ----------------
    doc_heading(doc, "2. Problem Statement, Objectives and Scope", 1)

    doc_heading(doc, "2.1 Problem Statement", 2)
    doc_para(
        doc,
        "Publicly observable attack-surface information is distributed "
        "across multiple data sources and may be incomplete, stale or "
        "difficult to attribute. The project addresses the need for a "
        "repeatable passive workflow that gathers selected public "
        "observations, correlates them with vulnerability metadata and "
        "compares findings across a defined company cohort."
    )

    doc_heading(doc, "2.2 Objectives", 2)
    doc_bullets(doc, [
        "Define a 35-company cohort with 20 Large and 15 Mid-sized companies.",
        "Discover subdomains through available Certificate Transparency sources.",
        "Perform public DNS resolution and collect A, AAAA and CNAME observations.",
        "Enrich public IP addresses with RIPEstat ASN and routing information.",
        "Collect indexed observations from Shodan InternetDB.",
        "Enrich CVE identifiers using NVD metadata and CVSS information.",
        "Evaluate NVD configuration criteria against observed CPE evidence.",
        "Enrich CVEs using the CISA KEV catalog and FIRST EPSS.",
        "Perform DNS/email security and certificate metadata analysis.",
        "Compare Large and Mid-sized groups descriptively.",
        "Produce reproducible datasets, a dashboard and research documentation.",
    ])

    doc_heading(doc, "2.3 Scope", 2)
    doc_para(
        doc,
        "The project is restricted to passive public-data collection and "
        "deterministic analysis. It does not include active vulnerability "
        "scanning, exploitation, credential testing, port scanning, "
        "takeover confirmation or intrusive validation."
    )

    doc_heading(doc, "2.4 Cohort Definition", 2)
    doc_para(
        doc,
        f"The cohort contains {M['companies']} companies: "
        f"{M['large_companies']} Large and {M['mid_sized_companies']} "
        "Mid-sized. The classifications follow the project's documented "
        "revenue-based cohort rules and evidence records."
    )

    doc.add_page_break()

    # ---------------- 3 METHODOLOGY ----------------
    doc_heading(doc, "3. Research Design and Methodology", 1)

    doc_para(
        doc,
        "The research follows a sequential, deterministic pipeline. "
        "Collection modules write raw observations, enrichment modules "
        "add public metadata, analysis modules produce normalized datasets, "
        "and the dashboard and report generators consume the processed data."
    )

    steps = [
        ("Step 1 - Cohort and domain inventory",
         "Establish company identifiers, legal names, official domains, size categories and evidence URLs."),
        ("Step 2 - Certificate Transparency discovery",
         "Collect certificate-related domain observations from the selected passive CT sources, recording source coverage and pagination limitations."),
        ("Step 3 - DNS enrichment",
         "Resolve collected names using public DNS queries and retain lookup outcomes, including successes, no-answer, NXDOMAIN, timeout and other outcomes."),
        ("Step 4 - ASN enrichment",
         "Use RIPEstat information to associate global IP addresses with origin ASN and routing/registration data."),
        ("Step 5 - Shodan InternetDB",
         "Retrieve indexed ports, CPE observations and CVE identifiers for collected IP addresses."),
        ("Step 6 - NVD enrichment",
         "Retrieve CVE descriptions, CVSS metadata, affected-product criteria and configuration structures."),
        ("Step 7 - Configuration correlation",
         "Compare observed CPE strings with NVD configuration criteria and preserve distinct evidence outcomes."),
        ("Step 8 - KEV and EPSS enrichment",
         "Join CVEs to CISA KEV catalog membership and FIRST EPSS scores."),
        ("Step 9 - Risk prioritization",
         "Generate review-priority labels while retaining CVSS, KEV, EPSS and configuration evidence as separate fields."),
        ("Step 10 - Comparative analysis and reporting",
         "Summarize company-level observations, compare cohort groups and generate research outputs."),
    ]

    for title, description in steps:
        doc_heading(doc, title, 2)
        doc_para(doc, description)

    doc_heading(doc, "3.1 Evidence Classification", 2)

    evidence = M["evidence_counts"]
    if evidence:
        rows = [
            [name, value]
            for name, value in evidence.items()
        ]
        doc_table(doc, ["Evidence Status", "IP-CVE Observations"], rows)

    doc_para(
        doc,
        "A configuration-match candidate indicates that the observed "
        "CPE evidence matched the evaluated NVD configuration criteria. "
        "It does not prove that the component is currently installed, "
        "owned by the company or exploitable in the observed environment."
    )

    doc.add_page_break()

    # ---------------- 4 DATA SOURCES ----------------
    doc_heading(doc, "4. Data Sources and Collection Coverage", 1)

    source_rows = [
        ["Certificate Transparency", "CTLogs.dev and other available CT source observations", "Subdomain and certificate-list metadata"],
        ["DNS", "Public DNS resolver lookups", "A, AAAA, CNAME and email-security records"],
        ["RIPEstat", "Public routing and registration data", "ASN and IP enrichment"],
        ["Shodan InternetDB", "Indexed public Internet observations", "Ports, CPEs and CVEs"],
        ["NVD", "National Vulnerability Database", "CVE descriptions, CVSS and configurations"],
        ["CISA KEV", "Known Exploited Vulnerabilities catalog", "Known-exploitation catalog membership"],
        ["FIRST EPSS", "Exploit Prediction Scoring System", "CVE exploitation probability score and percentile"],
    ]

    doc_table(
        doc,
        ["Source", "Service / Dataset", "Research Use"],
        source_rows,
        font_size=7,
    )

    doc_heading(doc, "4.1 Current Dataset Volumes", 2)

    volume_rows = [
        ["CTLogs subdomain observations", M["ctlogs_subdomain_rows"]],
        ["Other CT subdomain observations", M["other_ct_subdomain_rows"]],
        ["DNS/IP raw observations", M["dns_observations"]],
        ["ASN raw observations", M["asn_observations"]],
        ["Shodan InternetDB observations", M["shodan_observations"]],
        ["Inventoried IP addresses", M["inventoried_ips"]],
        ["IP-CVE observations", M["ip_cve_observations"]],
        ["Unique CVEs in correlation", M["unique_cves_in_correlation"]],
        ["NVD enrichment records", len(D["nvd"])],
        ["EPSS enrichment records", M["epss_records"]],
        ["Certificate-list observations", M["certificate_observations"]],
    ]

    doc_table(doc, ["Dataset", "Records"], volume_rows)

    doc_heading(doc, "4.2 Coverage Interpretation", 2)
    doc_para(
        doc,
        "Coverage is source-specific. CT history windows, API rate limits, "
        "page limits and DNS resolution outcomes can result in incomplete "
        "observations. The project preserves status fields and does not "
        "treat missing observations as evidence of zero exposure."
    )

    if not D["coverage"].empty:
        doc_heading(doc, "4.3 Company Collection Coverage", 2)
        cols = [
            c for c in [
                "company_id", "company_name",
                "ct_status", "dns_status",
                "asn_status", "shodan_status",
            ]
            if c in D["coverage"].columns
        ]
        if cols:
            df_table(doc, D["coverage"][cols], max_rows=35, font_size=6)

    doc.add_page_break()

    # ---------------- 5 DNS / INFRA ----------------
    doc_heading(doc, "5. DNS and Infrastructure Analysis", 1)

    doc_para(
        doc,
        "DNS observations connect discovered names with publicly resolvable "
        "IP addresses and aliases. The project retains DNS lookup outcomes "
        "so historical CT discovery can be distinguished from current "
        "resolution. RIPEstat enrichment adds routing and ASN context to "
        "global IP observations."
    )

    doc_heading(doc, "5.1 DNS Security Assessment", 2)

    if not D["dns_summary"].empty:
        df_table(
            doc,
            D["dns_summary"],
            columns=[
                "company_id", "company_name",
                "spf_status", "dmarc_status",
                "dmarc_policy",
            ],
            max_rows=35,
            font_size=6,
        )

    doc_heading(doc, "5.2 CNAME Target Assessment", 2)

    if not D["cname"].empty and "assessment" in D["cname"].columns:
        cname_counts = (
            D["cname"]["assessment"]
            .value_counts()
            .rename_axis("Assessment")
            .reset_index(name="Observations")
        )
        df_table(doc, cname_counts)

    doc_para(
        doc,
        "DNS-only potential dangling targets are candidates for manual "
        "review. Their classification does not confirm a subdomain "
        "takeover. Shared cloud and CDN infrastructure can also complicate "
        "ownership attribution."
    )

    doc_heading(doc, "5.3 Shared IP Analysis", 2)

    if not D["shared_summary"].empty:
        df_table(doc, D["shared_summary"])

    if not D["shared"].empty:
        doc_para(
            doc,
            f"The shared-IP inventory contains "
            f"{M['inventoried_ips']:,} IP records. The dataset records "
            "company association counts and attribution categories. "
            "The IP-CVE correlation was separately cross-checked against "
            "this inventory; the observed correlation rows were associated "
            "with single-company IP records in the current snapshot."
        )

    doc.add_page_break()

    # ---------------- 6 CVE / CVSS ----------------
    doc_heading(doc, "6. CVE, CVSS and Configuration Evidence Analysis", 1)

    doc_para(
        doc,
        "CVE identifiers extracted from indexed InternetDB observations "
        "were enriched using NVD. The correlation stage evaluated observed "
        "CPE evidence against NVD configuration criteria. The output "
        "retains the evaluation status, matched criteria, uncertainty "
        "and evidence explanation."
    )

    cve_rows = [
        ["IP-CVE observations", M["ip_cve_observations"]],
        ["Unique CVEs in correlation", M["unique_cves_in_correlation"]],
        ["Unique CVE-linked IPs", M["unique_cve_linked_ips"]],
        ["Configuration-match candidates", M["configuration_candidates"]],
        ["Manual-review records", M["manual_reviews"]],
        ["Configurations not satisfied", M["configurations_not_satisfied"]],
        ["No-match observations", M["no_match"]],
    ]
    doc_table(doc, ["Metric", "Result"], cve_rows)

    doc_heading(doc, "6.1 Evidence Status Distribution", 2)

    if M["evidence_counts"]:
        doc_table(
            doc,
            ["Evidence Status", "Observations"],
            [[k, v] for k, v in M["evidence_counts"].items()],
        )

    doc_heading(doc, "6.2 CVSS Severity Distribution", 2)

    if M["severity_counts"]:
        doc_table(
            doc,
            ["Severity", "IP-CVE Observations"],
            [[k, v] for k, v in M["severity_counts"].items()],
        )

    doc_para(
        doc,
        "CVSS severity describes the vulnerability's technical severity "
        "under the associated scoring model. It is not a direct measure "
        "of company-level business risk. Product identity, affected "
        "version, environmental configuration and asset attribution "
        "require further verification."
    )

    doc.add_page_break()

    # ---------------- 7 KEV / EPSS ----------------
    doc_heading(doc, "7. CISA KEV and FIRST EPSS Enrichment", 1)

    epss_mean = (
        f"{M['epss_mean']:.4f}"
        if M["epss_mean"] is not None else "N/A"
    )

    epss_max = (
        f"{M['epss_max']:.5f}"
        if M["epss_max"] is not None else "N/A"
    )

    doc_table(doc, ["Metric", "Result"], [
        ["CISA KEV matches", M["kev_matches"]],
        ["EPSS records", M["epss_records"]],
        ["Mean EPSS score", epss_mean],
        ["Maximum EPSS score", epss_max],
        ["EPSS records >= 0.50", M["high_epss_records"]],
    ])

    doc_heading(doc, "7.1 KEV Matches", 2)

    if not D["kev"].empty and "is_kev" in D["kev"].columns:
        kev_rows = D["kev"][true_mask(D["kev"]["is_kev"])].copy()
        cols = [
            c for c in [
                "cve_id", "vendor_project", "product",
                "date_added", "due_date",
                "known_ransomware_campaign_use",
            ]
            if c in kev_rows.columns
        ]
        if cols:
            df_table(doc, kev_rows[cols], max_rows=20, font_size=6)

    doc_heading(doc, "7.2 EPSS Score Interpretation", 2)
    doc_para(
        doc,
        "EPSS provides a probability estimate of exploitation activity "
        "over the following 30-day period. It is a CVE-level predictive "
        "signal, not confirmation that a particular company asset was "
        "exploited. The project's >= 0.50 threshold is an operational "
        "research triage threshold, not an official FIRST risk category."
    )

    doc.add_page_break()

    # ---------------- 8 RISK ----------------
    doc_heading(doc, "8. Risk Prioritization and Company-Level Findings", 1)

    priority_rows = [
        ["P1 - KEV configuration candidate", M["risk_p1"]],
        ["P2 - High EPSS configuration candidate", M["risk_p2"]],
        ["P3 - Other configuration candidates", M["risk_p3"]],
        ["P4 - Manual review", M["risk_p4"]],
        ["P5 - No current configuration match", M["risk_p5"]],
    ]
    doc_table(doc, ["Review Priority", "IP-CVE Observations"], priority_rows)

    doc_para(
        doc,
        "The prioritization labels are intended to organize further "
        "investigation. P1 identifies an IP-CVE configuration candidate "
        "whose CVE is listed in CISA KEV. P2 identifies a configuration "
        "candidate with EPSS at or above 0.50 that is not P1. P3 captures "
        "other configuration candidates. P4 identifies manual-review "
        "records. P5 captures no-match and configuration-not-satisfied "
        "records. The labels do not constitute confirmed vulnerability "
        "ratings."
    )

    doc_heading(doc, "8.1 Company-Level Summary", 2)

    if not D["company_risk"].empty:
        cols = [
            c for c in [
                "company_id", "current_legal_name",
                "size_category", "data_status",
                "company_review_priority",
                "ip_cve_observations",
                "unique_cves_observed",
                "kev_configuration_match_observations",
                "high_epss_configuration_candidate_observations",
            ]
            if c in D["company_risk"].columns
        ]
        if cols:
            df_table(
                doc,
                D["company_risk"][cols].sort_values(
                    "company_id"
                ),
                max_rows=40,
                font_size=6,
            )

    doc_para(
        doc,
        f"The company-level output retains all {M['companies']} companies. "
        f"{M['companies_without_indexed_cves']} companies are marked as "
        "having no indexed CVE observations. This status is not a "
        "low-risk assessment and does not establish absence of exposure."
    )

    doc.add_page_break()

    # ---------------- 9 COMPARISON ----------------
    doc_heading(doc, "9. Large vs Mid-sized Comparative Analysis", 1)

    doc_para(
        doc,
        "The project compares aggregated observations for the Large and "
        "Mid-sized groups. Group totals summarize company-associated "
        "observations. Where the same underlying technology, IP or CVE "
        "appears in separate company associations, company-level sums "
        "can count those associations more than once."
    )

    if not GROUP_COMPARISON.empty:
        df_table(doc, GROUP_COMPARISON, max_rows=10, font_size=6)

    if not D["comparative"].empty:
        doc_heading(doc, "9.1 Existing Comparative Findings", 2)
        df_table(doc, D["comparative"], max_rows=15, font_size=6)

    doc_heading(doc, "9.2 Interpretation", 2)
    doc_para(
        doc,
        "The comparison is descriptive rather than causal. Differences "
        "may be affected by cohort composition, public infrastructure "
        "visibility, cloud/CDN use, data-source coverage, CT history, "
        "indexed Shodan coverage and the number of IP observations. "
        "The findings should not be interpreted as proving that company "
        "size causes a particular level of security exposure."
    )

    doc.add_page_break()

    # ---------------- 10 CERTIFICATES ----------------
    doc_heading(doc, "10. Certificate Metadata Analysis", 1)

    doc_table(doc, ["Metric", "Current Result"], [
        ["Certificate-list observations", M["certificate_observations"]],
        ["Companies represented", M["certificate_companies_represented"]],
        ["Successful list collections", M["certificate_successful_companies"]],
        ["Full details collected", M["certificate_details_collected"]],
    ])

    if not D["certificate_status"].empty:
        doc_heading(doc, "10.1 Collection Status", 2)
        status_report = D["cohort"][
            ["company_id", "current_legal_name", "official_domain"]
        ].rename(columns={
            "current_legal_name": "cohort_company_name",
            "official_domain": "cohort_domain",
        }).merge(
            D["certificate_status"],
            on="company_id",
            how="left",
            sort=False,
        )

        status_report["company_name"] = status_report[
            "company_name"
        ].fillna(status_report["cohort_company_name"])
        status_report["root_domain"] = status_report[
            "root_domain"
        ].fillna(status_report["cohort_domain"])
        status_report["collection_status"] = status_report[
            "collection_status"
        ].fillna("NO_STATUS_RECORD")

        cols = [
            c for c in [
                "company_id", "company_name", "root_domain",
                "collection_status", "pages_collected",
                "certificates_collected", "details_collected", "error",
            ]
            if c in status_report.columns
        ]
        df_table(doc, status_report[cols], max_rows=40, font_size=6)

        doc_para(
            doc,
            "Coverage note: Sasken Technologies Limited (A036) has no "
            "recorded certificate-collection status. The saved collector "
            "state shows that the 90-request daily budget was exhausted "
            "before Sasken was reached. NO_STATUS_RECORD therefore means "
            "the collection was not attempted in this run; it does not "
            "mean that the domain has no certificates."
        )

    if not D["certificates"].empty:
        cert = D["certificates"]

        if "issuer" in cert.columns:
            doc_heading(doc, "10.2 Leading Certificate Issuers", 2)
            top = (
                cert["issuer"].fillna("Unknown")
                .value_counts().head(10)
                .rename_axis("Issuer")
                .reset_index(name="Observations")
            )
            df_table(doc, top)

        if "key_algo" in cert.columns:
            doc_heading(doc, "10.3 Public Key Algorithms", 2)
            alg = (
                cert["key_algo"].fillna("Unknown")
                .value_counts()
                .rename_axis("Algorithm")
                .reset_index(name="Observations")
            )
            df_table(doc, alg)

    doc_para(
        doc,
        "The current certificate dataset contains list-level metadata "
        "including certificate identifiers, matched names, validity "
        "dates, issuers, key-algorithm labels and SAN counts. Full "
        "certificate detail retrieval and comprehensive SAN extraction "
        "remain pending. Collection coverage is incomplete and must "
        "not be represented as a complete certificate inventory."
    )

    doc.add_page_break()

    # ---------------- 11 RISK REGISTER / FRAMEWORK ----------------
    doc_heading(doc, "11. Research Risk Register and Framework Mapping", 1)

    if not D["risk_register"].empty:
        doc_heading(doc, "11.1 Research Risk Register", 2)
        cols = [
            c for c in [
                "risk_id", "risk_category",
                "risk_description", "priority",
            ]
            if c in D["risk_register"].columns
        ]
        if cols:
            df_table(doc, D["risk_register"][cols], max_rows=20, font_size=6)

    if not D["framework"].empty:
        doc_heading(doc, "11.2 Framework Mapping", 2)
        df_table(doc, D["framework"], max_rows=25, font_size=6)

    doc_para(
        doc,
        "Framework mappings are thematic research references. They do "
        "not establish control implementation, compliance, certification "
        "or audit assurance for any company."
    )

    doc.add_page_break()

    # ---------------- 12 LIMITATIONS ----------------
    doc_heading(doc, "12. Ethical Considerations, Limitations and Threats to Validity", 1)

    doc_heading(doc, "12.1 Ethical Considerations", 2)
    doc_para(
        doc,
        "The project uses publicly available information and passive "
        "collection. It does not attempt exploitation, credential "
        "validation, service disruption or intrusive testing. Findings "
        "are presented as research observations and should be handled "
        "responsibly. Company attribution is restricted to evidence "
        "available in the project datasets."
    )

    doc_heading(doc, "12.2 Limitations", 2)
    doc_bullets(doc, [
        "CT data may be constrained by source history windows, rate limits and pagination caps.",
        "Current DNS lookup outcomes do not guarantee that historical names remain active.",
        "RIPEstat ASN and routing data do not independently prove organizational ownership of an IP.",
        "Shodan InternetDB represents indexed observations and may be stale or incomplete.",
        "CPE observations do not prove software ownership, current installation or affected version.",
        "NVD configuration candidates require product, version and environmental verification.",
        "KEV membership and EPSS scores are CVE-level signals, not company compromise evidence.",
        "Cloud and CDN infrastructure may complicate attribution.",
        "OFSS uses a parent-company domain in the inventory and is not attributed without separate evidence.",
        "Certificate detail retrieval and complete SAN extraction are pending.",
        "Companies without indexed CVE observations must not be interpreted as having zero exposure.",
    ])

    doc_heading(doc, "12.3 Threats to Validity", 2)
    doc_para(
        doc,
        "The cohort is selected for this research and should not be "
        "assumed to represent the entire Indian IT sector. Public-data "
        "coverage differs by organization and source. Group-level "
        "differences may reflect infrastructure visibility and collection "
        "coverage as well as underlying technical factors. All quantitative "
        "comparisons should therefore be interpreted within the scope "
        "of the observed datasets."
    )

    doc.add_page_break()

    # ---------------- 13 CONCLUSION ----------------
    doc_heading(doc, "13. Conclusion and Future Work", 1)

    doc_para(
        doc,
        "The project implements a passive OSINT-based workflow for "
        "discovering and comparing publicly observable attack-surface "
        "information across 35 selected Indian IT companies. It combines "
        "Certificate Transparency observations, DNS and IP enrichment, "
        "RIPEstat information, Shodan InternetDB observations, NVD "
        "configuration evaluation, CISA KEV membership and FIRST EPSS "
        "scores."
    )

    doc_para(
        doc,
        f"The current processed correlation contains "
        f"{M['ip_cve_observations']:,} IP-CVE observations and "
        f"{M['unique_cves_in_correlation']:,} unique CVEs. The risk "
        f"prioritization output preserves all {M['companies']} cohort "
        "companies and distinguishes configuration candidates from "
        "manual-review, non-satisfied and no-match observations."
    )

    doc_para(
        doc,
        "The Large vs Mid-sized comparison provides a descriptive view "
        "of the collected observations. The findings are constrained by "
        "source coverage, asset attribution and the difference between "
        "indexed technology evidence and confirmed vulnerability status."
    )

    doc_heading(doc, "13.1 Future Work", 2)
    doc_bullets(doc, [
        "Complete eligible certificate collection and retrieve full certificate details and SANs.",
        "Expand certificate expiry, issuer and key-algorithm analysis.",
        "Evaluate package and ecosystem evidence for possible OSV enrichment where supported.",
        "Improve evidence-backed company asset attribution.",
        "Refresh public observations periodically and track changes over time.",
        "Extend dashboard reporting and reproducibility checks.",
        "Conduct separately authorized validation where active testing is required.",
    ])

    doc.add_page_break()

    # ---------------- REFERENCES ----------------
    doc_heading(doc, "References and Data Sources", 1)

    refs = [
        "[1] Certificate Transparency and CTLogs.dev. https://ctlogs.dev/",
        "[2] RIPE NCC, RIPEstat Data API. https://stat.ripe.net/docs/data_api",
        "[3] Shodan InternetDB. https://internetdb.shodan.io/",
        "[4] National Vulnerability Database. https://nvd.nist.gov/",
        "[5] CISA Known Exploited Vulnerabilities Catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "[6] FIRST, Exploit Prediction Scoring System. https://www.first.org/epss/",
        "[7] Public DNS standards and DNS resource-record concepts, IETF RFC 1034 and RFC 1035. https://www.rfc-editor.org/",
    ]

    doc_bullets(doc, refs)

    doc_para(
        doc,
        "Dataset access and report generation date: "
        + GENERATED_AT.strftime("%d %B %Y") + " UTC."
    )

    doc.add_page_break()

    # ---------------- APPENDIX A ----------------
    doc_heading(doc, "Appendix A. Cohort and Company-Level Summary", 1)

    if not D["cohort"].empty:
        df_table(
            doc,
            D["cohort"],
            columns=[
                "company_id",
                "current_legal_name",
                "official_domain",
                "size_category",
                "domain_relationship",
            ],
            max_rows=40,
            font_size=6,
        )

    doc_heading(doc, "Company Risk Summary", 2)

    if not D["company_risk"].empty:
        cols = [
            c for c in [
                "company_id", "current_legal_name",
                "size_category", "data_status",
                "company_review_priority",
                "ip_cve_observations",
                "unique_cves_observed",
                "kev_configuration_match_observations",
                "high_epss_configuration_candidate_observations",
            ]
            if c in D["company_risk"].columns
        ]
        if cols:
            df_table(
                doc,
                D["company_risk"][cols].sort_values("company_id"),
                max_rows=40,
                font_size=6,
            )

    doc.add_page_break()

    # ---------------- APPENDIX B ----------------
    doc_heading(doc, "Appendix B. Reproducibility and Project Outputs", 1)

    doc_bullets(doc, [
        "data/raw/: source-level public observations and raw API responses.",
        "data/processed/: normalized and enriched research datasets.",
        "src/collection/: deterministic collection and enrichment modules.",
        "scripts/analysis/: analysis and correlation scripts.",
        "scripts/reports/: export and report-generation scripts.",
        "dashboard/: Streamlit research dashboard.",
        "reports/exports/: consolidated CSV and JSON exports.",
        "reports/company_profiles/: individual company profiles.",
        "run_complete_pipeline.py: master pipeline entry point.",
    ])

    doc_para(
        doc,
        "The master pipeline is designed to log individual task outcomes "
        "and respect collection limits. Its current certificate collection "
        "stage can finish with coverage gaps when external API budgets or "
        "pagination limits are reached. Such gaps must remain visible in "
        "the final research documentation."
    )

    doc.core_properties.title = PROJECT_TITLE
    doc.core_properties.subject = "Academic project report"
    doc.core_properties.author = STUDENT_DETAILS
    doc.core_properties.keywords = (
        "Passive OSINT, Attack Surface, Indian IT, CVE, EPSS, KEV"
    )

    doc.save(DOCX_OUTPUT)
    return DOCX_OUTPUT


# ============================================================
# POWERPOINT HELPERS
# ============================================================

NAVY = RGBColor(23, 54, 93)
BLUE = RGBColor(36, 82, 122)
LIGHT = RGBColor(239, 244, 249)
PALE = RGBColor(222, 233, 243)
WHITE = RGBColor(255, 255, 255)
DARK = RGBColor(42, 53, 65)
GREY = RGBColor(99, 112, 126)
GREEN = RGBColor(46, 125, 82)
AMBER = RGBColor(181, 112, 28)
RED = RGBColor(170, 60, 60)


def add_text(slide, text, x, y, w, h, size=16, color=DARK,
             bold=False, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.05)
    tf.margin_right = Inches(0.05)
    tf.margin_top = Inches(0.03)
    tf.margin_bottom = Inches(0.03)

    p = tf.paragraphs[0]
    p.alignment = align
    p.text = str(text)

    for run in p.runs:
        run.font.name = "Aptos"
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = color

    return box


def add_rect(slide, x, y, w, h, fill, line=None, radius=False):
    shape_type = (
        MSO_SHAPE.ROUNDED_RECTANGLE if radius
        else MSO_SHAPE.RECTANGLE
    )

    shape = slide.shapes.add_shape(
        shape_type,
        Inches(x), Inches(y), Inches(w), Inches(h)
    )

    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = line or fill
    return shape


def add_header(slide, title, subtitle=None, number=None):
    add_rect(slide, 0, 0, 13.333, 0.16, NAVY)

    add_text(
        slide, title,
        0.55, 0.32, 12.2, 0.48,
        size=24, color=NAVY, bold=True,
    )

    if subtitle:
        add_text(
            slide, subtitle,
            0.58, 0.84, 12.0, 0.36,
            size=10, color=GREY,
        )

    add_text(
        slide,
        "PASSIVE OSINT RESEARCH | 35 INDIAN IT COMPANIES",
        0.55, 7.16, 9.5, 0.18,
        size=7, color=GREY,
    )

    if number is not None:
        add_text(
            slide, f"{number:02d} / 12",
            11.95, 7.12, 0.8, 0.2,
            size=8, color=GREY, align=PP_ALIGN.RIGHT,
        )


def add_bullet_list(slide, items, x, y, w, h, size=15,
                    color=DARK, gap=10):
    box = slide.shapes.add_textbox(
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.08)
    tf.margin_right = Inches(0.06)
    tf.margin_top = Inches(0.05)

    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = "• " + str(item)
        p.space_after = Pt(gap)
        p.font.name = "Aptos"
        p.font.size = Pt(size)
        p.font.color.rgb = color

    return box


def add_card(slide, x, y, w, h, label, value, detail="",
             accent=BLUE):
    add_rect(slide, x, y, w, h, LIGHT, PALE, radius=True)
    add_rect(slide, x, y, 0.08, h, accent)

    add_text(
        slide, label.upper(),
        x + 0.18, y + 0.13, w - 0.3, 0.25,
        size=8, color=GREY, bold=True,
    )

    add_text(
        slide, value,
        x + 0.18, y + 0.46, w - 0.3, 0.48,
        size=25, color=NAVY, bold=True,
    )

    if detail:
        add_text(
            slide, detail,
            x + 0.18, y + h - 0.39, w - 0.3, 0.25,
            size=8, color=GREY,
        )


def add_ppt_table(slide, headers, rows, x, y, w, h,
                  font_size=10, header_fill=NAVY):
    if not headers:
        return

    rows = list(rows)
    cols = len(headers)

    table_shape = slide.shapes.add_table(
        len(rows) + 1,
        cols,
        Inches(x), Inches(y), Inches(w), Inches(h),
    )
    table = table_shape.table

    for c, header in enumerate(headers):
        cell = table.cell(0, c)
        cell.text = str(header)
        cell.fill.solid()
        cell.fill.fore_color.rgb = header_fill
        cell.margin_left = Inches(0.05)
        cell.margin_right = Inches(0.04)

        for p in cell.text_frame.paragraphs:
            for run in p.runs:
                run.font.name = "Aptos"
                run.font.size = Pt(font_size)
                run.font.bold = True
                run.font.color.rgb = WHITE

    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = table.cell(r, c)
            cell.text = short(value, 55)
            cell.fill.solid()
            cell.fill.fore_color.rgb = (
                WHITE if r % 2 else LIGHT
            )
            cell.margin_left = Inches(0.05)
            cell.margin_right = Inches(0.04)

            for p in cell.text_frame.paragraphs:
                for run in p.runs:
                    run.font.name = "Aptos"
                    run.font.size = Pt(font_size - 1)
                    run.font.color.rgb = DARK

    return table_shape


def add_bar_list(slide, items, x, y, w, row_h=0.42, max_value=None):
    if not items:
        return

    if max_value is None:
        max_value = max([v for _, v in items] + [1])

    for i, (label, value) in enumerate(items):
        yy = y + i * row_h

        add_text(
            slide, label,
            x, yy, 3.1, 0.28,
            size=9, color=DARK,
        )

        bar_width = max(0.05, (w - 4.0) * value / max_value)

        add_rect(
            slide, x + 3.25, yy + 0.02,
            bar_width, 0.2, BLUE, radius=True,
        )

        add_text(
            slide, fmt(value),
            x + 3.35 + bar_width, yy,
            0.65, 0.24,
            size=9, color=GREY,
        )


def new_slide(prs, title, subtitle, number):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_header(slide, title, subtitle, number)
    return slide


# ============================================================
# BUILD EXACTLY 12 SLIDES
# ============================================================

def make_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    # SLIDE 1 - COVER
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_rect(slide, 0, 0, 13.333, 7.5, NAVY)
    add_rect(slide, 0.72, 0.82, 0.12, 4.9, RGBColor(91, 160, 205))

    add_text(
        slide, "ACADEMIC RESEARCH PROJECT",
        1.15, 1.02, 10.7, 0.35,
        size=12, color=PALE, bold=True,
    )

    add_text(
        slide,
        "PASSIVE OSINT-BASED\nATTACK SURFACE DISCOVERY",
        1.1, 1.72, 11.4, 1.55,
        size=30, color=WHITE, bold=True,
    )

    add_text(
        slide,
        "Comparative Security Analysis of 35 Indian IT Companies",
        1.15, 3.55, 10.8, 0.65,
        size=19, color=PALE,
    )

    add_text(
        slide,
        "20 Large companies  |  15 Mid-sized companies",
        1.15, 4.45, 10.5, 0.4,
        size=14, color=WHITE,
    )

    add_text(
        slide,
        f"{COLLEGE}\n{DEPARTMENT}\n{ACADEMIC_YEAR}",
        1.15, 5.3, 9.5, 0.85,
        size=11, color=PALE,
    )

    add_text(
        slide, STUDENT_DETAILS + "  |  " + GUIDE_DETAILS,
        1.15, 6.55, 11.4, 0.3,
        size=9, color=PALE,
    )

    # SLIDE 2 - SCOPE
    slide = new_slide(
        prs,
        "Study Overview and Objectives",
        "A consistent passive research workflow across a selected Indian IT company cohort.",
        2,
    )

    add_card(slide, 0.65, 1.55, 2.8, 1.42, "Companies", str(M["companies"]), "Selected cohort")
    add_card(slide, 3.62, 1.55, 2.8, 1.42, "Large", str(M["large_companies"]), "Companies")
    add_card(slide, 6.59, 1.55, 2.8, 1.42, "Mid-sized", str(M["mid_sized_companies"]), "Companies")
    add_card(slide, 9.56, 1.55, 2.8, 1.42, "Unique CVEs", fmt(M["unique_cves_in_correlation"]), "In IP-CVE correlation", GREEN)

    add_bullet_list(
        slide,
        [
            "Discover public subdomains and infrastructure observations.",
            "Enrich DNS, IP and ASN information using public sources.",
            "Analyze indexed CPE and CVE observations with NVD evidence.",
            "Add CISA KEV and FIRST EPSS signals for research triage.",
            "Compare Large and Mid-sized groups descriptively.",
            "Document coverage, attribution and evidence limitations.",
        ],
        0.9, 3.45, 11.5, 3.2, size=15,
    )

    # SLIDE 3 - METHODOLOGY
    slide = new_slide(
        prs,
        "End-to-End Research Methodology",
        "Deterministic Python modules; passive public-data collection; no active vulnerability scanning.",
        3,
    )

    steps = [
        ("01", "Cohort"),
        ("02", "CT discovery"),
        ("03", "DNS"),
        ("04", "IP / ASN"),
        ("05", "Shodan"),
        ("06", "NVD"),
        ("07", "CPE correlation"),
        ("08", "KEV"),
        ("09", "EPSS"),
        ("10", "Risk + comparison"),
    ]

    for i, (num_label, label) in enumerate(steps):
        row = i // 5
        col = i % 5
        x = 0.65 + col * 2.55
        y = 1.85 + row * 2.0

        add_rect(slide, x, y, 2.25, 1.22, LIGHT, PALE, radius=True)
        add_text(
            slide, num_label,
            x + 0.12, y + 0.12, 0.55, 0.35,
            size=15, color=BLUE, bold=True,
        )
        add_text(
            slide, label,
            x + 0.12, y + 0.58, 2.0, 0.4,
            size=12, color=NAVY, bold=True,
        )

    add_text(
        slide,
        "Raw observations  →  Enrichment  →  Evidence correlation  →  Analysis  →  Dashboard and reports",
        0.85, 6.25, 11.7, 0.4,
        size=13, color=BLUE, bold=True, align=PP_ALIGN.CENTER,
    )

    # SLIDE 4 - DATA COVERAGE
    slide = new_slide(
        prs,
        "Data Sources and Collection Coverage",
        "Observed dataset volumes in the current project snapshot.",
        4,
    )

    source_rows = [
        ["CTLogs subdomain rows", fmt(M["ctlogs_subdomain_rows"])],
        ["Other CT subdomain rows", fmt(M["other_ct_subdomain_rows"])],
        ["DNS/IP observations", fmt(M["dns_observations"])],
        ["ASN observations", fmt(M["asn_observations"])],
        ["Shodan observations", fmt(M["shodan_observations"])],
        ["Certificate-list observations", fmt(M["certificate_observations"])],
        ["NVD CVE records", fmt(len(D["nvd"]))],
        ["KEV enrichment records", fmt(len(D["kev"]))],
        ["EPSS enrichment records", fmt(M["epss_records"])],
    ]

    add_ppt_table(
        slide, ["Dataset", "Rows"],
        source_rows,
        0.8, 1.55, 6.0, 4.95,
        font_size=10,
    )

    add_card(
        slide, 7.25, 1.75, 2.3, 1.45,
        "Inventoried IPs", fmt(M["inventoried_ips"]),
        "From shared IP inventory",
    )

    add_card(
        slide, 9.8, 1.75, 2.3, 1.45,
        "CVE observations", fmt(M["ip_cve_observations"]),
        "IP-CVE correlation",
    )

    add_bullet_list(
        slide,
        [
            "CT history and pagination are source-limited.",
            "Some certificate collection remains incomplete.",
            "Missing observations do not establish absence of exposure.",
        ],
        7.35, 3.65, 4.9, 2.4, size=13,
    )

    # SLIDE 5 - DNS AND INFRASTRUCTURE
    slide = new_slide(
        prs,
        "DNS and Infrastructure Findings",
        "Public resolution, routing context and alias assessment.",
        5,
    )

    cname_counts = (
        D["cname"]["assessment"].value_counts()
        if not D["cname"].empty and "assessment" in D["cname"].columns
        else pd.Series(dtype=int)
    )

    cname_rows = [
        [str(k), fmt(v)]
        for k, v in cname_counts.items()
    ]

    add_ppt_table(
        slide,
        ["CNAME target assessment", "Observations"],
        cname_rows or [["No data", "N/A"]],
        0.75, 1.55, 5.6, 3.0,
        font_size=10,
    )

    add_card(
        slide, 6.75, 1.55, 2.45, 1.35,
        "DNS observations", fmt(M["dns_observations"]),
        "Raw DNS/IP dataset",
    )

    add_card(
        slide, 9.45, 1.55, 2.45, 1.35,
        "ASN observations", fmt(M["asn_observations"]),
        "RIPEstat enrichment",
    )

    add_bullet_list(
        slide,
        [
            "DNS outcomes are retained, including unsuccessful lookups.",
            "RIPEstat provides routing and registration context, not proof of asset ownership.",
            "Potential dangling CNAMEs require manual review; no takeover is confirmed.",
            "Cloud/CDN and shared hosting can complicate IP attribution.",
        ],
        0.9, 4.85, 11.5, 1.75, size=13,
    )

    # SLIDE 6 - CVE EVIDENCE
    slide = new_slide(
        prs,
        "CVE Correlation and Evidence Classification",
        "NVD configuration criteria compared with Shodan-observed CPE evidence.",
        6,
    )

    evidence_rows = [
        [k, fmt(v)]
        for k, v in M["evidence_counts"].items()
    ]

    add_ppt_table(
        slide,
        ["Evidence status", "IP-CVE observations"],
        evidence_rows,
        0.75, 1.55, 6.1, 4.7,
        font_size=11,
    )

    add_card(
        slide, 7.2, 1.65, 2.3, 1.35,
        "IP-CVE records", fmt(M["ip_cve_observations"]),
        "Unique IP-CVE pairs",
    )

    add_card(
        slide, 9.75, 1.65, 2.3, 1.35,
        "Unique CVEs", fmt(M["unique_cves_in_correlation"]),
        "In correlation",
    )

    add_bullet_list(
        slide,
        [
            "Configuration-match candidates are not confirmed vulnerabilities.",
            "Product ownership, affected version and environment need verification.",
            "Manual-review and non-satisfied outcomes remain distinct.",
        ],
        7.25, 3.45, 5.0, 2.5, size=13,
    )

    # SLIDE 7 - SEVERITY
    slide = new_slide(
        prs,
        "CVSS Severity Analysis",
        "Severity distribution across current IP-CVE observations.",
        7,
    )

    sev_items = list(M["severity_counts"].items())

    if sev_items:
        add_bar_list(
            slide,
            [(str(k), int(v)) for k, v in sev_items],
            1.0, 1.75, 8.7,
            row_h=0.72,
        )

    add_bullet_list(
        slide,
        [
            "CVSS describes technical vulnerability severity.",
            "Severity does not independently represent business risk.",
            "Observed CPEs and versions may be incomplete or stale.",
            "Configuration evidence must be reviewed before making vulnerability claims.",
        ],
        1.0, 5.45, 11.2, 1.35, size=12,
    )

    # SLIDE 8 - KEV AND EPSS
    slide = new_slide(
        prs,
        "CISA KEV and FIRST EPSS Enrichment",
        "Known-exploitation catalog membership and predictive probability are separate signals.",
        8,
    )

    add_card(
        slide, 0.8, 1.45, 2.7, 1.45,
        "KEV matches", fmt(M["kev_matches"]),
        "CVEs in CISA catalog",
        RED,
    )

    add_card(
        slide, 3.75, 1.45, 2.7, 1.45,
        "EPSS records", fmt(M["epss_records"]),
        "CVEs enriched",
    )

    add_card(
        slide, 6.7, 1.45, 2.7, 1.45,
        "Mean EPSS",
        f"{M['epss_mean']:.2%}" if M["epss_mean"] is not None else "N/A",
        "Probability score",
    )

    add_card(
        slide, 9.65, 1.45, 2.7, 1.45,
        "EPSS >= 0.50", fmt(M["high_epss_records"]),
        "Project review threshold",
        AMBER,
    )

    kev_matches_df = (
        D["kev"][true_mask(D["kev"]["is_kev"])].copy()
        if not D["kev"].empty and "is_kev" in D["kev"].columns
        else pd.DataFrame()
    )

    if not kev_matches_df.empty:
        cols = [
            c for c in [
                "cve_id", "vendor_project", "product",
                "known_ransomware_campaign_use",
            ]
            if c in kev_matches_df.columns
        ]
        rows = [
            [short(v, 34) for v in row]
            for row in kev_matches_df[cols].values.tolist()
        ]
        add_ppt_table(
            slide,
            [c.replace("_", " ").title() for c in cols],
            rows,
            0.75, 3.25, 11.8, 2.8,
            font_size=8,
        )

    add_text(
        slide,
        "KEV/EPSS do not prove exploitation or compromise of a company asset.",
        0.9, 6.35, 11.5, 0.35,
        size=12, color=RED, bold=True, align=PP_ALIGN.CENTER,
    )

    # SLIDE 9 - LARGE VS MID
    slide = new_slide(
        prs,
        "Large vs Mid-sized Comparative Analysis",
        "Company-associated aggregates and per-company averages.",
        9,
    )

    if not GROUP_COMPARISON.empty:
        group_rows = []

        selected_metrics = [
            "ip_cve_observations",
            "unique_cves_observed",
            "configuration_match_candidate_observations",
            "kev_configuration_match_observations",
            "high_epss_configuration_candidate_observations",
        ]

        for _, row in GROUP_COMPARISON.iterrows():
            category = row["size_category"]

            for metric in selected_metrics:
                total_col = f"{metric} sum"
                mean_col = f"{metric} mean"

                if total_col in GROUP_COMPARISON.columns:
                    group_rows.append([
                        category,
                        metric.replace("_", " "),
                        fmt(row[total_col]),
                        fmt(row[mean_col]) if mean_col in GROUP_COMPARISON.columns else "N/A",
                    ])

        add_ppt_table(
            slide,
            ["Group", "Metric", "Total", "Mean per company"],
            group_rows,
            0.7, 1.55, 11.95, 4.85,
            font_size=8,
        )
    else:
        add_text(
            slide,
            "Group comparison dataset is not available.",
            1.0, 2.0, 10.5, 0.5,
            size=16,
        )

    add_text(
        slide,
        "Descriptive comparison only; totals may count company-associated observations and do not establish causation.",
        0.85, 6.55, 11.6, 0.35,
        size=10, color=GREY, align=PP_ALIGN.CENTER,
    )

    # SLIDE 10 - COMPANY PRIORITIES
    slide = new_slide(
        prs,
        "Company-Level Risk Review Priorities",
        "All 35 companies are retained; no indexed CVE observations are not interpreted as zero exposure.",
        10,
    )

    company = D["company_risk"].copy()

    if not company.empty:
        sort_cols = [
            c for c in [
                "kev_configuration_match_observations",
                "high_epss_configuration_candidate_observations",
                "ip_cve_observations",
            ]
            if c in company.columns
        ]

        if sort_cols:
            company = company.sort_values(
                sort_cols,
                ascending=False,
            )

        name_col = find_column(
            company,
            ["current_legal_name", "company_name", "company_names"],
        )

        display_cols = [
            c for c in [
                name_col,
                "size_category",
                "company_review_priority",
                "ip_cve_observations",
                "kev_configuration_match_observations",
                "high_epss_configuration_candidate_observations",
            ]
            if c and c in company.columns
        ]

        rows = [
            [short(v, 37) for v in row]
            for row in company[display_cols].head(12).values.tolist()
        ]

        add_ppt_table(
            slide,
            [c.replace("_", " ").title() for c in display_cols],
            rows,
            0.65, 1.5, 12.0, 4.9,
            font_size=8,
        )

    add_text(
        slide,
        f"{M['companies_without_indexed_cves']} companies have no indexed CVE observations in the current snapshot.",
        0.85, 6.55, 11.6, 0.3,
        size=10, color=AMBER, bold=True,
    )

    # SLIDE 11 - LIMITATIONS
    slide = new_slide(
        prs,
        "Limitations and Ethical Considerations",
        "Interpretation must account for source coverage, attribution and evidence quality.",
        11,
    )

    add_bullet_list(
        slide,
        [
            "CT sources have history windows, pagination limits and rate limits.",
            "DNS results describe observed resolution outcomes at collection time.",
            "RIPEstat routing data do not prove organizational ownership.",
            "Shodan InternetDB contains indexed observations that may be stale.",
            "CPE/CVE matches are candidates, not confirmed vulnerabilities.",
            "KEV and EPSS are CVE-level signals, not proof of company compromise.",
            "Full certificate details and comprehensive SAN retrieval remain pending.",
            "OFSS parent-domain attribution is intentionally excluded without separate evidence.",
            "No active vulnerability scanning or exploitation was performed.",
        ],
        0.85, 1.55, 11.8, 4.95, size=13, gap=8,
    )

    # SLIDE 12 - CONCLUSION
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_rect(slide, 0, 0, 13.333, 7.5, NAVY)

    add_text(
        slide, "Conclusion and Future Work",
        0.8, 0.65, 11.5, 0.6,
        size=28, color=WHITE, bold=True,
    )

    add_bullet_list(
        slide,
        [
            "A deterministic passive OSINT workflow was implemented for 35 selected Indian IT companies.",
            "The current analysis combines DNS, ASN, Shodan, NVD, KEV and EPSS evidence.",
            "Large vs Mid-sized findings are descriptive and constrained by collection coverage.",
            "Next: complete eligible certificate details and SAN collection.",
            "Extend validation, refresh observations and improve company attribution.",
        ],
        1.0, 1.65, 11.3, 3.3, size=16, color=WHITE, gap=13,
    )

    add_rect(slide, 1.0, 5.35, 11.25, 0.95, RGBColor(36, 82, 122), radius=True)

    add_text(
        slide,
        "Passive observations support research triage - not confirmation of exploitable vulnerabilities.",
        1.25, 5.62, 10.75, 0.4,
        size=14, color=WHITE, bold=True, align=PP_ALIGN.CENTER,
    )

    add_text(
        slide,
        f"{COLLEGE} | {ACADEMIC_YEAR} | Slide 12 / 12",
        0.9, 6.9, 11.3, 0.25,
        size=9, color=PALE, align=PP_ALIGN.CENTER,
    )

    if len(prs.slides) != 12:
        raise RuntimeError(
            f"Presentation must contain exactly 12 slides; found {len(prs.slides)}."
        )

    prs.core_properties.title = PROJECT_TITLE
    prs.core_properties.subject = "12-slide academic research presentation"
    prs.core_properties.author = STUDENT_DETAILS
    prs.core_properties.keywords = "Passive OSINT, Indian IT, Attack Surface"

    prs.save(PPTX_OUTPUT)
    return PPTX_OUTPUT, len(prs.slides)


# ============================================================
# GENERATE BOTH DELIVERABLES
# ============================================================

def main():
    print("=" * 70)
    print("GENERATING FINAL ACADEMIC DELIVERABLES")
    print("=" * 70)

    if len(D["cohort"]) != 35:
        raise RuntimeError(
            f"Expected 35 cohort companies, found {len(D['cohort'])}."
        )

    docx_path = make_academic_report()
    pptx_path, slide_count = make_presentation()

    METRICS_OUTPUT.write_text(
        json.dumps(M, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("\nACADEMIC DELIVERABLES GENERATED")
    print("DOCX:", docx_path)
    print("DOCX bytes:", docx_path.stat().st_size)
    print("PPTX:", pptx_path)
    print("PPTX bytes:", pptx_path.stat().st_size)
    print("PowerPoint slides:", slide_count)
    print("Cohort companies:", M["companies"])
    print("IP-CVE observations:", M["ip_cve_observations"])
    print("Unique CVEs:", M["unique_cves_in_correlation"])
    print("Certificate observations:", M["certificate_observations"])
    print("Metrics JSON:", METRICS_OUTPUT)
    print("\nGeneration status: PASSED")


if __name__ == "__main__":
    main()
