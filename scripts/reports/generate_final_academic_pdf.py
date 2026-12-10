from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, KeepTogether
)

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "reports"
REPORTS.mkdir(exist_ok=True)
SOURCE_DOCX = REPORTS / "Final_Academic_Project_Report.docx"
OUTPUT = REPORTS / "Passive_OSINT_Final_Academic_Report.pdf"

GREEN = colors.HexColor("#174C45")
TEAL = colors.HexColor("#245B57")
CHARCOAL = colors.HexColor("#34434A")
COPPER = colors.HexColor("#B66A3C")
SAGE = colors.HexColor("#EEF4F1")
PALE = colors.HexColor("#F6F8F7")
BODY = colors.HexColor("#263238")
MUTED = colors.HexColor("#607078")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(
    name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold",
    fontSize=20, leading=25, textColor=GREEN, alignment=TA_CENTER,
    spaceAfter=10*mm
))
styles.add(ParagraphStyle(
    name="Institution", parent=styles["Normal"], fontName="Helvetica-Bold",
    fontSize=11, leading=15, textColor=CHARCOAL, alignment=TA_CENTER
))
styles.add(ParagraphStyle(
    name="H1x", parent=styles["Heading1"], fontName="Helvetica-Bold",
    fontSize=15, leading=18, textColor=GREEN, spaceBefore=2*mm,
    spaceAfter=3*mm, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="H2x", parent=styles["Heading2"], fontName="Helvetica-Bold",
    fontSize=10.5, leading=13, textColor=CHARCOAL, spaceBefore=2*mm,
    spaceAfter=1.5*mm, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="Bodyx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=8.6, leading=12.1, textColor=BODY, spaceAfter=2.2*mm
))
styles.add(ParagraphStyle(
    name="Smallx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=7.2, leading=9.3, textColor=BODY, spaceAfter=1*mm
))
styles.add(ParagraphStyle(
    name="Captionx", parent=styles["BodyText"], fontName="Helvetica-Oblique",
    fontSize=7, leading=9, textColor=MUTED, alignment=TA_CENTER
))
styles.add(ParagraphStyle(
    name="Centerx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=9, leading=13, textColor=CHARCOAL, alignment=TA_CENTER
))

def P(text, style="Bodyx"):
    return Paragraph(text, styles[style])

def para(text, style="Bodyx"):
    return P(text, style)

def heading(text):
    return P(text, "H1x")

def sub(text):
    return P(text, "H2x")

def bullet(text):
    return P("&#8226;&nbsp; " + text, "Bodyx")

def make_table(headers, rows, widths=None, font=7.5):
    data = [[P(escape(str(x)), "Smallx") for x in headers]]
    for row in rows:
        data.append([P(escape(str(x)), "Smallx") for x in row])
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), TEAL),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("BACKGROUND", (0,1), (-1,-1), colors.white),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, SAGE]),
        ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#C8D4D0")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 5),
        ("RIGHTPADDING", (0,0), (-1,-1), 5),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
    ]))
    return t

def on_page(canvas, doc):
    canvas.saveState()
    w, h = A4
    if doc.page > 1:
        canvas.setStrokeColor(colors.HexColor("#D6E0DC"))
        canvas.setLineWidth(0.5)
        canvas.line(18*mm, h-14*mm, w-18*mm, h-14*mm)
        canvas.setFont("Helvetica-Bold", 7)
        canvas.setFillColor(GREEN)
        canvas.drawString(18*mm, h-11*mm, "PASSIVE OSINT ATTACK-SURFACE STUDY")
        canvas.setStrokeColor(colors.HexColor("#D6E0DC"))
        canvas.line(18*mm, 14*mm, w-18*mm, 14*mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18*mm, 9*mm, "B V Raju Institute of Technology | CSE")
        canvas.drawRightString(w-18*mm, 9*mm, f"Page {doc.page}")
    canvas.restoreState()

doc = SimpleDocTemplate(
    str(OUTPUT), pagesize=A4,
    rightMargin=18*mm, leftMargin=18*mm,
    topMargin=20*mm, bottomMargin=19*mm,
    title="Passive OSINT-Based Attack Surface Discovery and Comparative Security Analysis",
    author="B V Raju Institute of Technology"
)

story = []

# PAGE 1 — COVER, ABSTRACT, EXECUTIVE SNAPSHOT
story += [
    Spacer(1, 10*mm),
    P("B V RAJU INSTITUTE OF TECHNOLOGY, HYDERABAD", "Institution"),
    P("Department of Computer Science and Engineering", "Centerx"),
    Spacer(1, 14*mm),
    P("FINAL ACADEMIC PROJECT REPORT", "Institution"),
    Spacer(1, 5*mm),
    P("Passive OSINT-Based Attack Surface Discovery and Comparative Security Analysis of 35 Indian IT Companies", "CoverTitle"),
    P("Submitted by: [Student Name(s) and Roll Number(s)]", "Centerx"),
    Spacer(1, 2*mm),
    P("Project guide: [Project Guide Name and Designation]", "Centerx"),
    P("Academic year: 2026–2027", "Centerx"),
    P("Report generated: 10 December 2026", "Centerx"),
    Spacer(1, 8*mm),
    heading("Abstract"),
    para("This study develops a deterministic, passive Open-Source Intelligence (OSINT) workflow to discover and compare publicly observable attack-surface information across 35 selected Indian IT companies: 20 Large and 15 Mid-sized. The workflow combines Certificate Transparency (CT) discovery, public DNS resolution, IP and routing enrichment, Shodan InternetDB observations, National Vulnerability Database (NVD) enrichment, CISA Known Exploited Vulnerabilities (KEV) membership and FIRST Exploitation Prediction Scoring System (EPSS) scores."),
    para("The processed dataset contains 871 IP-CVE observations covering 579 unique CVEs. Of these observations, 768 are configuration-match candidates, 9 require manual review, 15 have configurations not satisfied and 79 have no current match. The certificate-list dataset contains 6,948 observations. Findings are intended for research triage and cohort comparison; indexed CPE/CVE evidence is not proof of an exploitable vulnerability or compromise."),
    sub("Study snapshot"),
    make_table(["Research measure", "Observed result"], [
        ("Companies in cohort", "35 (20 Large; 15 Mid-sized)"),
        ("DNS observations", "9,527"),
        ("Inventoried IP addresses", "1,938; including 74 shared across selected companies"),
        ("IP-CVE observations / unique CVEs", "871 / 579"),
        ("Configuration-match candidates", "768"),
        ("Certificate-list observations", "6,948"),
    ], [78*mm, 92*mm]),
    Spacer(1, 2*mm),
    P("Declaration: This is an academic research document. The final submitted version must be reviewed, verified and approved by the student(s) and project guide. Student and guide names, roll numbers and signatures must be completed by the authors.", "Smallx"),
    PageBreak()
]

# PAGE 2 — INTRODUCTION, PROBLEM, OBJECTIVES, SCOPE
story += [
    heading("1. Introduction and Research Context"),
    para("Organizations maintain digital footprints across domains, subdomains, IP addresses, cloud services, web applications, certificates and externally indexed technology information. These visible assets form part of an organization's external attack surface. Understanding this footprint can support defensive asset discovery and security review."),
    para("Public information is distributed across independent sources and differs in freshness, completeness and attribution quality. A domain name found in a certificate record may no longer resolve; an IP may belong to shared cloud infrastructure; and a product identifier observed by an indexing service may not prove that a vulnerable component is currently installed. This research therefore combines multiple passive sources while retaining evidence status and uncertainty."),
    sub("Problem statement"),
    para("There is a need for a repeatable method to collect selected public observations, connect domain and infrastructure evidence, enrich indexed CVE information, and compare findings across a defined cohort without performing intrusive testing or overstating vulnerability status."),
    sub("Research objectives"),
    bullet("Define a cohort of 35 Indian IT companies using documented revenue-based rules: 20 Large and 15 Mid-sized."),
    bullet("Discover subdomains through passive Certificate Transparency sources and resolve public DNS A, AAAA and CNAME records."),
    bullet("Enrich global IP observations with RIPEstat routing and ASN context and Shodan InternetDB indexed observations."),
    bullet("Enrich CVEs with NVD metadata, CVSS, affected-product configuration criteria, CISA KEV and FIRST EPSS."),
    bullet("Classify correlation evidence, prioritize further review and compare Large and Mid-sized groups descriptively."),
    bullet("Produce reproducible datasets, company-level summaries, a dashboard and research documentation."),
    sub("Scope and research questions"),
    para("The work is restricted to public-data collection and deterministic processing. It excludes active vulnerability scanning, port scanning, exploitation, credential testing, takeover confirmation and intrusive validation. The research asks what domain, DNS, IP and certificate information is publicly observable; what indexed technology and CVE observations are associated with the IP inventory; how observed CPE evidence compares with NVD configuration criteria; and what descriptive differences and data limitations arise between the two cohort groups."),
    para("The cohort is a selected research sample and should not be treated as representative of the entire Indian IT sector.", "Smallx"),
    PageBreak()
]

# PAGE 3 — ARCHITECTURE AND PIPELINE
story += [
    heading("2. System Architecture and Research Method"),
    para("The implementation follows a sequential pipeline. Collection modules preserve source observations, enrichment modules add public metadata, analysis modules produce normalized datasets, and reporting components consume the processed outputs. The workflow is deterministic Python processing; no AI model is used."),
    make_table(["Stage", "Input and operation", "Output / purpose"], [
        ("1. Cohort inventory", "Company IDs, legal names, official domains, size and evidence URLs", "Defined 35-company research cohort"),
        ("2. CT discovery", "Passive certificate-related domain observations", "Discovered names with source and coverage status"),
        ("3. DNS resolution", "Public A, AAAA and CNAME lookups", "Current DNS outcomes and IP associations"),
        ("4. Routing context", "Global IPs queried against RIPEstat", "Origin ASN and routing/registration context"),
        ("5. Indexed services", "IP observations queried against Shodan InternetDB", "Indexed ports, CPEs and CVE identifiers"),
        ("6. CVE enrichment", "NVD descriptions, CVSS and configuration structures", "CVE metadata and product criteria"),
        ("7. Evidence correlation", "Observed CPE compared with NVD configuration criteria", "Candidate, manual-review, not-satisfied and no-match statuses"),
        ("8. Risk signals", "CISA KEV membership and FIRST EPSS scores", "Separate exploitation-related CVE signals"),
        ("9. Analysis and outputs", "Company/group aggregation and validation", "Risk priorities, comparative results, dashboard, CSV/JSON and PDF"),
    ], [28*mm, 77*mm, 65*mm]),
    Spacer(1, 3*mm),
    sub("Evidence interpretation"),
    para("A configuration-match candidate means that observed CPE evidence matched evaluated NVD configuration criteria. It does not prove that the component is currently installed, belongs to the selected company, is running an affected version or is exploitable in the observed environment. The result is a lead for verification, not a confirmed vulnerability."),
    sub("Processing design"),
    para("Raw observations are retained separately from normalized and enriched datasets. Company identifiers provide consistent joins across the cohort. Collection status, lookup outcomes and evidence classifications are retained so that missing, unsuccessful and positive observations are not collapsed into one category. Group comparisons aggregate company-associated observations and may count the same underlying technology or CVE in more than one company association."),
    PageBreak()
]

# PAGE 4 — DATA SOURCES, INFRASTRUCTURE AND COVERAGE
story += [
    heading("3. Data Sources, Collection and Infrastructure Findings"),
    para("The study uses public Certificate Transparency data, public DNS resolution, RIPEstat, Shodan InternetDB, NVD, the CISA KEV catalog and FIRST EPSS. The sources serve different purposes: CT supports historical certificate-name discovery; DNS describes current public resolution outcomes; RIPEstat adds routing context; InternetDB supplies indexed IP-level observations; and NVD/KEV/EPSS enrich CVE identifiers."),
    make_table(["Dataset / measure", "Current volume"], [
        ("CTLogs subdomain observations", "1,865"),
        ("Other CT subdomain observations", "797"),
        ("DNS/IP raw observations", "9,527"),
        ("ASN observations", "1,938"),
        ("Shodan InternetDB observations", "1,938"),
        ("Inventoried IP addresses", "1,938"),
        ("CNAME observations", "1,061"),
    ], [100*mm, 70*mm]),
    sub("DNS and shared infrastructure"),
    para("DNS observations connect discovered names with publicly resolvable addresses and aliases. The current shared-IP inventory records 1,938 IP addresses: 1,864 are associated with one selected company and 74 with multiple selected companies. Across the inventory there are 2,107 company-IP associations, including 243 associations involving shared IPs; one IP is associated with as many as eight selected companies. These associations require care because cloud, CDN and shared-hosting services can serve multiple organizations."),
    para("The CNAME assessment records 1,048 targets that resolve, 7 with no A/AAAA records and 6 potential dangling-target candidates. A DNS-only candidate is not confirmation of a subdomain takeover and requires independent manual review."),
    sub("Coverage interpretation"),
    para("CT discovery covered 34 of 35 companies through at least one source. CTLogs is limited to a 90-day history window; one company reached a pagination limit, while Cert Spotter recorded rate limits for 17 companies. CT history windows, rate limits and pagination caps constrain discovery. DNS outcomes represent the lookup state at collection time and do not establish that historical names were continuously active. RIPEstat describes public routing and registration associations, not definitive organizational ownership. Shodan InternetDB reflects indexed observations and may be incomplete or stale; 791 of 1,938 unique IP lookups returned no indexed data. Missing observations must not be interpreted as zero exposure."),
    para("The company inventory retains all 35 companies. Parent-domain observations are not automatically attributed to a subsidiary without supporting evidence; the OFSS parent-domain relationship is treated cautiously.", "Smallx"),
    PageBreak()
]

# PAGE 5 — CVE, EPSS, KEV, RISK
story += [
    heading("4. CVE Correlation and Evidence-Based Prioritization"),
    para("CVE identifiers observed through Shodan InternetDB were enriched using NVD metadata. The correlation process compares observed CPE strings with NVD affected-product configuration criteria and records the resulting evidence status. The dataset contains 871 IP-CVE observations and 579 unique CVEs across 34 CVE-linked IPs."),
    make_table(["Evidence classification", "Observations", "Interpretation"], [
        ("Configuration-match candidate", "768", "Observed CPE matched evaluated NVD configuration criteria"),
        ("Needs manual review", "9", "Evidence is insufficient for an automated conclusion"),
        ("Configuration not satisfied", "15", "Evaluated configuration conditions were not satisfied"),
        ("No match", "79", "No current configuration match was established"),
    ], [49*mm, 24*mm, 97*mm]),
    sub("CVSS severity distribution"),
    make_table(["Severity", "IP-CVE observations"], [
        ("Critical", "140"), ("High", "333"), ("Medium", "351"), ("Low", "47")
    ], [80*mm, 90*mm]),
    para("CVSS describes technical vulnerability severity under its scoring model; it is not a direct company-level business-risk measure. Product identity, affected version, environment and asset attribution require further verification."),
    sub("KEV and EPSS enrichment"),
    make_table(["Signal", "Current result"], [
        ("CISA KEV matches", "6"),
        ("EPSS records", "579"),
        ("Mean EPSS score", "0.1380"),
        ("Maximum EPSS score", "0.99999"),
        ("EPSS records at or above 0.50", "53"),
    ], [80*mm, 90*mm]),
    para("CISA KEV membership is a known-exploitation signal at the CVE level. FIRST EPSS estimates the probability of exploitation activity over the following 30 days. Neither signal proves that a particular company asset was exploited. The project's EPSS threshold of 0.50 is an operational research triage threshold, not an official FIRST category."),
    sub("Research review priorities"),
    make_table(["Priority", "Observations", "Rule"], [
        ("P1", "28", "Configuration candidate with CVE listed in KEV"),
        ("P2", "69", "Configuration candidate with EPSS ≥ 0.50, not P1"),
        ("P3", "671", "Other configuration-match candidates"),
        ("P4", "9", "Manual-review records"),
        ("P5", "94", "No-match and configuration-not-satisfied records"),
    ], [20*mm, 28*mm, 122*mm]),
    PageBreak()
]

# PAGE 6 — GROUP COMPARISON
story += [
    heading("5. Large vs Mid-Sized Comparative Analysis"),
    para("The cohort contains 20 Large and 15 Mid-sized companies. The comparison below aggregates company-associated observations from the current company-risk dataset. It is descriptive: shared infrastructure, source coverage and repeated company associations can affect totals. The figures do not establish that company size causes a particular level of exposure."),
    make_table(["Measure", "Large (20)", "Mid-sized (15)"], [
        ("IP-CVE observations", "614", "257"),
        ("Group-wide distinct CVE IDs", "519", "162"),
        ("Company-CVE pairs (sum across companies)", "584", "223"),
        ("CVE-bearing IP associations", "22", "12"),
        ("Configuration-match candidates", "552", "216"),
        ("KEV configuration-match observations", "21", "7"),
        ("High-EPSS configuration candidates", "72", "25"),
        ("Manual-review observations", "3", "6"),
        ("Critical-severity candidates", "108", "26"),
        ("High-severity candidates", "221", "78"),
    ], [78*mm, 46*mm, 46*mm]),
    Spacer(1, 2*mm),
    sub("Infrastructure visibility and coverage"),
    make_table(["Measure", "Large (20)", "Mid-sized (15)"], [
        ("DNS names", "2,146", "516"),
        ("Company-global-IP associations", "1,693", "414"),
        ("Shodan successful IP associations", "978", "317"),
        ("Shodan no-data IP associations", "715", "97"),
        ("CVE-bearing IP percentage", "2.25%", "3.79%"),
        ("Shodan no-data percentage", "42.23%", "23.43%"),
        ("Candidate share", "89.90%", "84.05%"),
    ], [78*mm, 46*mm, 46*mm]),
    sub("Interpretation"),
    para("The Large cohort contributes a higher total number of IP-CVE observations and configuration candidates in this snapshot. The Mid-sized cohort has a higher proportion of CVE-bearing IP associations, while the Large cohort has a higher Shodan no-data proportion. These patterns should be interpreted alongside differences in cohort size, observed infrastructure, cloud/CDN use, CT discovery and source coverage."),
    para("The company-CVE pair totals (584 Large; 223 Mid-sized) count a CVE once for each company with which it is associated. The group-wide distinct CVE counts are 519 for Large and 162 for Mid-sized. The CVE-bearing IP percentages use successful Shodan IP associations as their denominators (22/978 and 12/317); no-data percentages use all successful plus no-data associations (715/1,693 and 97/414). Candidate share is calculated over IP-CVE observations (552/614 and 216/257). These are descriptive company-associated measures, not independent vulnerability counts or evidence of a causal size effect."),
    PageBreak()
]

# PAGE 7 — CERTIFICATES, VALIDATION, ETHICS, LIMITATIONS
story += [
    heading("6. Certificate Metadata, Validation and Research Governance"),
    sub("Certificate metadata"),
    make_table(["Certificate measure", "Current result"], [
        ("Certificate-list observations", "6,948"),
        ("Companies represented", "33"),
        ("Successful list collections", "30"),
        ("Full certificate details collected", "0"),
    ], [95*mm, 75*mm]),
    para("The current dataset contains list-level metadata such as certificate identifiers, matched names, validity dates, issuers, key-algorithm labels and SAN counts. Full certificate-detail retrieval and comprehensive SAN extraction remain pending; the dataset is not a complete certificate inventory. Sasken Technologies Limited (A036) has no recorded certificate status because the saved collector state indicates that the 90-request daily budget was exhausted before the company was reached. NO_STATUS_RECORD means not attempted in this run, not that no certificates exist."),
    para("Among the recorded certificate observations, the leading issuers include DigiCert (1,379), Let's Encrypt (1,349), Google Trust Services (1,168), GlobalSign (1,146) and Amazon (837). Key-algorithm observations are predominantly RSA 2048 (5,465), followed by ECDSA P-256 (1,172) and RSA 4096 (274). These counts describe the collected list metadata only."),
    sub("Validation and reproducibility"),
    para("The project includes Python syntax checks, automated tests, project-wide compilation, dependency consistency checks and source-control whitespace checks. These validate software structure and repeatability, not the accuracy or completeness of third-party observations. Raw source observations and normalized processed datasets are retained separately; company profiles and consolidated CSV/JSON exports support review."),
    sub("Framework mapping"),
    para("The research maps selected observations thematically to ISO/IEC 27001:2022, NIST Cybersecurity Framework 2.0, CIS Controls 8.1 and SOC 2 Trust Services Criteria. These are research mappings only. They do not establish control implementation, compliance, certification or audit assurance for any company."),
    sub("Ethical scope and limitations"),
    para("The work uses public information and passive collection. No exploitation, credential validation, service disruption or intrusive testing was performed. Key limitations include CT history and rate limits, current DNS versus historical names, uncertain IP ownership, stale indexed Shodan data, incomplete CPE/version evidence, cloud/CDN attribution, CVE-level rather than asset-level KEV/EPSS signals, and incomplete certificate detail collection. Twenty-two companies have no indexed CVE observations; this is not evidence of zero exposure."),
    PageBreak()
]

# PAGE 8 — CONCLUSION, FUTURE WORK, REFS
story += [
    heading("7. Conclusion and Future Work"),
    para("This project implements a reproducible passive OSINT workflow for discovering and comparing publicly observable attack-surface information across 35 selected Indian IT companies. It combines CT-based name discovery, public DNS resolution, IP and RIPEstat enrichment, Shodan InternetDB observations, NVD configuration evaluation, CISA KEV membership and FIRST EPSS scores."),
    para("The current processed correlation contains 871 IP-CVE observations and 579 unique CVEs. Evidence classification distinguishes 768 configuration-match candidates from 9 manual-review records, 15 configurations not satisfied and 79 no-match observations. The risk-prioritization output retains all 35 cohort companies and separates CVSS severity, KEV membership, EPSS probability and configuration evidence."),
    para("The Large versus Mid-sized analysis provides a descriptive comparison of the collected observations. Its interpretation is constrained by source coverage, asset attribution, shared infrastructure and the distinction between indexed technology evidence and confirmed vulnerability status. The certificate dataset is useful for preliminary metadata analysis but requires further collection before it can be considered comprehensive."),
    sub("Future work"),
    bullet("Complete eligible certificate collection and retrieve full certificate details and SANs."),
    bullet("Expand certificate expiry, issuer and key-algorithm analysis."),
    bullet("Improve evidence-backed company asset attribution and review shared infrastructure."),
    bullet("Refresh public observations periodically and track changes over time."),
    bullet("Extend dashboard reporting, automated validation and reproducibility checks."),
    bullet("Conduct separately authorized validation if active testing is required."),
    sub("Reproducibility and project outputs"),
    make_table(["Project location", "Purpose"], [
        ("data/raw/", "Source-level public observations and raw API responses"),
        ("data/processed/", "Normalized and enriched research datasets"),
        ("src/collection/", "Deterministic collection and enrichment modules"),
        ("scripts/analysis/", "Analysis and correlation scripts"),
        ("scripts/reports/", "Export and report-generation scripts"),
        ("dashboard/", "Streamlit research dashboard"),
        ("reports/exports/ and reports/company_profiles/", "CSV/JSON exports and company-level profiles"),
        ("run_complete_pipeline.py", "Master pipeline entry point"),
    ], [70*mm, 100*mm]),
    sub("References and data sources"),
    P("[1] CTLogs.dev, Certificate Transparency data: https://ctlogs.dev/", "Smallx"),
    P("[2] RIPE NCC, RIPEstat Data API: https://stat.ripe.net/docs/data_api", "Smallx"),
    P("[3] Shodan InternetDB: https://internetdb.shodan.io/", "Smallx"),
    P("[4] National Vulnerability Database: https://nvd.nist.gov/", "Smallx"),
    P("[5] CISA Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "Smallx"),
    P("[6] FIRST, Exploit Prediction Scoring System: https://www.first.org/epss/", "Smallx"),
    P("[7] IETF RFC 1034 and RFC 1035, Domain Names and DNS: https://www.rfc-editor.org/", "Smallx"),
    P("Dataset access and report generation date: 10 December 2026 UTC.", "Smallx"),
]

doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
print("PDF generated:", OUTPUT)
print("Source DOCX preserved:", SOURCE_DOCX.exists())
print("Output size (bytes):", OUTPUT.stat().st_size)
print("Target: 8 pages; verify page count after generation before submission.")
