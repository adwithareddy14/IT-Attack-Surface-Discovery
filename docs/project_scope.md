# Project Scope

## Project Title

Passive OSINT-Based Attack Surface Discovery and Comparative Security Analysis of 35 Indian IT Companies

## 1. Research Aim

To develop a Python-based framework that collects, organises, validates and analyses publicly observable digital asset information associated with 35 selected Indian IT companies using passive, non-intrusive OSINT techniques.

The research aims to compare publicly observable attack-surface characteristics, examine potential technology and CVE associations, assess collection coverage and identify limitations in publicly available security intelligence.

## 2. Research Objectives

1. Identify and verify the official domains of 35 selected Indian IT companies.
2. Collect publicly available subdomain and Certificate Transparency information.
3. Examine public DNS records and associated IP addresses.
4. Identify IP routing and ASN registration information using public infrastructure data.
5. Retrieve publicly indexed service, technology and vulnerability metadata.
6. Enrich Shodan-reported CVEs using the National Vulnerability Database (NVD).
7. Evaluate potential CVE applicability using available product, version and configuration evidence.
8. Develop structured datasets for company-level and company-size-level comparative analysis.
9. Analyse collection coverage, shared infrastructure, evidence limitations and potential external security risks.
10. Develop an interactive dashboard and research report presenting the findings.

## 3. Research Scope

The project examines the following publicly observable information:

- Official company domains and domain relationships.
- Subdomains identified through Certificate Transparency sources.
- Public DNS records, including A, AAAA and CNAME records.
- Publicly resolved IP addresses.
- Autonomous System Number (ASN) and routing information.
- Publicly indexed service and technology metadata.
- Common Platform Enumeration (CPE) observations.
- Shodan-reported Common Vulnerabilities and Exposures (CVE).
- NVD vulnerability descriptions, severity and configuration information.
- Potential product-version and configuration-based CVE correlations.
- Comparative security observations across company-size categories.

### 3.1 Risk Assessment and Framework Mapping

The research maintains a structured risk register covering limitations and potential risks associated with:

- CVE applicability and evidence confidence.
- IP and infrastructure attribution.
- Certificate Transparency collection coverage.
- Shodan indexing coverage.
- Domain ownership and parent-company attribution.
- DNS resolution outcomes.
- Product and CPE identification.

Relevant security frameworks and standards used for thematic mapping include:

- NIST Cybersecurity Framework 2.0.
- ISO/IEC 27001:2022.
- CIS Controls v8.1.
- SOC 2 Trust Services Criteria.
- OWASP Top 10 (2025).

Framework mapping is intended to demonstrate the relevance of the research observations to recognised security practices. It does not establish that any organisation implements the mapped controls, holds a certification or complies with a particular framework.

## 4. Research Methodology

The project uses Python for passive data collection, processing, enrichment, validation and comparative analysis.

### 4.1 Data Sources

| Source | Purpose |
|---|---|
| Cert Spotter | Certificate Transparency observations and subdomain discovery |
| CTLogs.dev | Additional certificate and subdomain observations |
| Public DNS resolver | A, AAAA and CNAME record resolution |
| RIPEstat | IP network, ASN and routing information |
| Shodan InternetDB | Publicly indexed ports, CPEs, hostnames, tags and CVEs |
| National Vulnerability Database (NVD) | CVE descriptions, severity scores and configuration information |

### 4.2 Processing and Analysis

The methodology follows these stages:

1. Company identification, verification and cohort selection.
2. Official domain inventory creation.
3. Certificate Transparency data collection.
4. DNS resolution and IP extraction.
5. ASN and routing information enrichment.
6. Shodan InternetDB lookups.
7. CVE extraction and NVD enrichment.
8. CVE configuration and version-evidence correlation.
9. Company-level and company-size-level comparative analysis.
10. Collection coverage, shared-IP and research limitation assessment.
11. Risk register and security-framework mapping.

### 4.3 CVE Evidence Classification

CVE observations are classified according to available NVD configuration and product-version evidence.

The classifications are:

- `CONFIGURATION_MATCH_CANDIDATE`: Available evidence satisfies the evaluated vulnerable configuration criteria.
- `NO_MATCH`: Available evidence does not establish a match with the evaluated vulnerable product criteria.
- `CONFIGURATION_NOT_SATISFIED`: Required configuration conditions are not satisfied.
- `NEEDS_MANUAL_REVIEW`: Available information is insufficient for automated evaluation.

A configuration-match candidate is not a confirmed vulnerability. Publicly indexed CPEs and IP-CVE associations do not independently prove software ownership, component applicability, deployment configuration or exploitability.

## 5. Research Dataset and Company Cohort

The final research cohort consists of **35 selected Indian IT companies**:

- Large companies: 20.
- Mid-sized companies: 15.

Company classification is based on consolidated revenue thresholds defined in this document.

Each selected company is assigned a unique company ID. The company master dataset retains official domains, company identity, financial information, domain relationships and verification evidence.

The selected cohort includes Oracle Financial Services Software (OFSS). Its identified domain, `oracle.com`, belongs to its parent-company domain. Consequently, observations associated with that domain are not automatically attributed to OFSS. OFSS is retained in the cohort, but company-specific technical attribution requires separate evidence.

The research also retains additional verified and excluded company candidates in the verification dataset. These records are not part of the final selected cohort.

### 5.1 Dataset Organisation

The project maintains separate datasets for:

- Company verification and final cohort.
- Domain inventory.
- Raw Certificate Transparency observations.
- DNS observations.
- ASN and IP enrichment.
- Shodan InternetDB observations.
- Shodan CVE inventory.
- NVD CVE details and lookup status.
- IP-CVE correlation and version-evidence audit.
- Collection coverage.
- Company comparison and findings.
- Severity analysis.
- Shared-IP analysis.
- Research summary.
- Risk register.
- Security-framework mapping.

Raw observations and processed analytical outputs are maintained separately to preserve traceability.

## 6. Project Deliverables and Implementation Status

### Completed

- Verified company master dataset.
- Final 35-company research cohort.
- Domain inventory.
- Raw passive OSINT collection datasets.
- DNS, ASN and Shodan enrichment datasets.
- Shodan CVE inventory.
- NVD-enriched CVE dataset.
- CVE correlation and version-evidence audit.
- Company-level comparative datasets.
- Company-size-level comparative findings.
- Severity analysis.
- Collection coverage analysis.
- Shared-IP analysis.
- Research summary.
- Risk register.
- Security-framework mapping.
- Python collection, processing and analysis scripts.
- Automated validation tests.

### Completed

- Interactive Streamlit dashboard with nine sections.
- Core passive OSINT collection and processing.
- Comparative, severity, shared-IP and CVE evidence analysis.
- Risk register and security-framework mapping.
- Automated validation tests (15 passed).

### Pending

- Final academic research report.
- Final presentation.
- Final documentation and repository review.
- Consolidated documentation and repository review.

## 7. Research Limitations

1. Public OSINT sources may contain incomplete, outdated or inconsistent information.
2. Certificate Transparency datasets may have limited historical windows, rate limits or pagination restrictions.
3. DNS resolution represents the results returned during collection and does not establish permanent asset availability.
4. IP addresses may belong to shared hosting, cloud or CDN infrastructure. An observed association does not independently prove company ownership or control.
5. ASN and routing information represents network registration and routing evidence, not definitive asset ownership.
6. Shodan `no_data` responses indicate that no corresponding indexed InternetDB data was returned; they do not establish the absence of exposed services.
7. Shodan-reported CVEs are observations requiring further verification.
8. CPE and version matches do not establish that the affected software component is installed, enabled or exploitable.
9. NVD configuration data may be incomplete or require manual interpretation.
10. Companies with different collection coverage cannot be compared solely by raw observation counts.
11. Missing observations must not be interpreted as zero exposure or absence of risk.
12. Findings represent publicly observable information collected during the research period, not a continuous assessment of company infrastructure.

## 8. Ethical and Research Boundaries

The project is restricted to passive and publicly accessible information.

The research does not perform:

- Active port scanning.
- Network probing or service enumeration.
- Vulnerability scanning against company infrastructure.
- Exploitation or penetration testing.
- Authentication attempts.
- Denial-of-service testing.
- Unauthorised access or intrusive verification.

All findings are presented as research observations with appropriate evidence, attribution and confidence limitations.

## 9. Revenue and Currency Normalisation

- Company size classification uses consolidated revenue in INR crore.
- Large companies: revenue of at least INR 5,000 crore.
- Mid-sized companies: revenue of at least INR 500 crore and below INR 5,000 crore.
- Companies below INR 500 crore are excluded unless a documented justification applies.
- The final selected cohort contains 20 Large and 15 Mid-sized companies.
- For companies reporting in INR, use the reported consolidated revenue from operations, converted to INR crore where necessary.
- For calendar-year 2025 companies reporting in USD, use the RBI calendar-year annual average exchange rate of INR 87.1661 per USD (Handbook of Statistics on the Indian Economy 2025-26, Table 132).
- Conversion formula: INR crore = USD million * 87.1661 / 10.
- Retain the original reported revenue and currency separately from the normalised INR value.
- Converted INR figures are estimates for comparison and company-size classification, not the originally reported INR revenue.
- Record the financial reporting period and source evidence for every company.
- Do not mix calendar-year and financial-year revenue without clearly identifying the reporting period.