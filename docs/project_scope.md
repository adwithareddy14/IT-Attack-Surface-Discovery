
# Project Scope

## Project Title
Passive OSINT-Based Attack Surface Discovery and Comparative Analysis of 30 Indian IT Companies

## 1. Research Aim
To develop a Python-based framework that collects, organises and analyses publicly observable digital asset information associated with 30 selected Indian IT companies using non-intrusive OSINT techniques.

## 2. Research Objectives
1. Identify and verify the official domains of 30 Indian IT companies.
2. Collect publicly available subdomain and certificate information.
3. Examine publicly observable DNS records and IP associations.
4. Gather available indexed service and technology metadata from permitted sources.
5. Explore potential CVE correlations using publicly available product and vulnerability information.
6. Develop a structured dataset for comparative analysis.
7. Present findings through statistical analysis and an interactive dashboard.

## 3. Research Scope

The project will examine:

- Official company domains.
- Publicly recorded subdomains.
- Public DNS records.
- Public IP associations.
- SSL/TLS certificate metadata.
- Publicly indexed service information, where available.
- Technology metadata, where available.
- Potential CVE and product-version correlations.

## 3.1 Risk Assessment and Framework Mapping

The analysis will prioritise potential external security risks based on available evidence, severity, confidence and potential impact.

Relevant risks may be mapped to:
- NIST Cybersecurity Framework.
- ISO/IEC 27001.
- SOC 2 Trust Services Criteria.
- CIS Controls.
- OWASP Top 10.
- OWASP API Security Top 10.

Framework mapping is for security-control alignment and research purposes only. Public observations cannot establish an organisation's certification or compliance status.

## 4. Research Methodology

The research will use publicly accessible information from sources such as:

- Certificate Transparency databases.
- Public DNS information.
- RDAP registration data.
- Censys and Shodan, subject to access and usage restrictions.
- National Vulnerability Database (NVD).

Python will be used for collection, processing, validation and analysis.

## 5. Dataset

The initial research cohort will contain at least 30 selected Indian IT companies.

Each company will receive a unique company ID. Collected observations will retain their source, collection date, evidence and attribution confidence.

Additional companies entered through future dynamic lookup functionality will be stored separately from the original research cohort.

## 6. Expected Deliverables

- Verified company master dataset.
- Raw OSINT collection data.
- Cleaned and processed datasets.
- Python-based collection framework.
- Comparative statistical analysis.
- Interactive Streamlit dashboard.
- Research report.
- GitHub repository.
- Final presentation.
- Prioritised external security risk register.
- Risk-to-security-framework mapping.
- Remediation recommendations and prioritised roadmap.

## 7. Research Limitations

- Public sources may contain incomplete or outdated information.
- Some sources may restrict access or require API keys.
- Not every company will have the same amount of publicly available data.
- IP associations do not automatically establish infrastructure ownership.
- CVE correlations do not establish confirmed vulnerabilities.
- Findings represent observations available during the collection period.

## Revenue and Currency Normalisation

- Company size classification uses consolidated revenue in INR crore.
- Large companies: revenue of at least INR 5,000 crore.
- Mid-sized companies: revenue of at least INR 500 crore and below INR 5,000 crore.
- Companies below INR 500 crore are excluded unless a documented justification applies.
- The final selected cohort contains 20 Large and 10 Mid-sized companies.
- For companies reporting in INR, use the reported consolidated revenue from operations, converted to INR crore where necessary.
- For calendar-year 2025 companies reporting in USD, use the RBI calendar-year annual average exchange rate of INR 87.1661 per USD (Handbook of Statistics on the Indian Economy 2025-26, Table 132).
- Conversion formula: INR crore = USD million * 87.1661 / 10.
- Retain the original reported revenue and currency separately from the normalised INR value.
- Converted INR figures are estimates for comparison and company-size classification, not the originally reported INR revenue.
- Record the financial reporting period and source evidence for every company.
- Do not mix calendar-year and financial-year revenue without clearly identifying the reporting period.
