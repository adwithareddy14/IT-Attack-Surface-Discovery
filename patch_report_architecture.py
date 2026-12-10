from pathlib import Path
import re

path = Path("scripts/reports/generate_security_assessment_pdf.py")
source = path.read_text(encoding="utf-8")

marker = (
    "page()\n\n\n"
    "# ============================================================\n"
    "# 4. COHORT AND COLLECTION COVERAGE"
)

assert source.count(marker) == 1, "Insertion point not found exactly once."

section = '''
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
'''

source = source.replace(
    marker,
    section + "\n# ============================================================\n"
    "# 5. COHORT AND COLLECTION COVERAGE",
    1
)

source = re.sub(
    r'heading\("([0-9]+)\.',
    lambda match: (
        'heading("' + str(int(match.group(1)) + 1) + '.'
        if int(match.group(1)) >= 4 else match.group(0)
    ),
    source
)

source = source.replace(
    'print("Report sections: 14")',
    'print("Report sections: 15")'
)

path.write_text(source, encoding="utf-8")
print("Architecture section inserted; subsequent sections renumbered.")