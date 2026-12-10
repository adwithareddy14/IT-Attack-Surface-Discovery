# Passive OSINT-Based Attack Surface Discovery and Comparative Security Analysis of 35 Indian IT Companies

## Overview

This project implements a Python-based framework for passive Open Source Intelligence (OSINT) collection and comparative security analysis of 35 selected Indian IT companies.

It examines publicly observable digital assets, DNS and network infrastructure, indexed service and technology information, and vulnerability-related evidence. The research compares Large and Mid-sized companies to identify differences in observable attack-surface characteristics, infrastructure exposure indicators, and collection coverage.

**Research cohort:** 35 companies — 20 Large and 15 Mid-sized.

## Research Objectives

- Identify and verify official company domains.
- Discover publicly recorded subdomains using Certificate Transparency sources.
- Collect public DNS records and associated IP addresses.
- Examine IP network, ASN and routing information.
- Retrieve publicly indexed service and technology metadata.
- Extract Shodan-reported CVEs and enrich them using NVD.
- Evaluate potential CVE applicability using product, version and configuration evidence.
- Enrich vulnerability information using CISA KEV and EPSS data.
- Compare observations across companies and company-size categories.
- Analyse collection coverage, shared infrastructure and research limitations.
- Present findings through an interactive dashboard and academic reports.

## Technology Stack

- Python
- Pandas and NumPy
- Requests
- dnspython
- Streamlit
- Plotly
- Pytest
- Git and GitHub

## Data Sources

| Source | Purpose |
|---|---|
| Cert Spotter | Certificate Transparency observations |
| CTLogs.dev | Additional certificate and subdomain observations |
| Public DNS resolver | A, AAAA and CNAME resolution |
| RIPEstat | IP network, ASN and routing information |
| Shodan InternetDB | Indexed ports, CPEs, hostnames, tags and CVEs |
| National Vulnerability Database (NVD) | CVE descriptions, severity and configuration information |
| CISA Known Exploited Vulnerabilities (KEV) | Known exploited vulnerability enrichment |
| FIRST EPSS | Exploit prediction probability scores |

## Research Architecture

```text
35 Selected Indian IT Companies
              |
              v
    Company and Domain Verification
              |
              v
   Certificate Transparency Sources
              |
              v
       DNS Resolution
              |
              v
      IP Address Inventory
              |
              v
       RIPEstat ASN Data
              |
              v
    Shodan InternetDB Metadata
              |
              v
       Shodan CVE Extraction
              |
              v
       NVD Enrichment
              |
       +------+------+
       |             |
       v             v
   CISA KEV        EPSS
       |             |
       +------+------+
              |
              v
    CVE Evidence Correlation
              |
              v
   Risk and Comparative Analysis
              |
       +------+------+
       |             |
       v             v
   Streamlit      PDF Reports
    Dashboard     and CSV Exports
```

## Research Methodology

1. Company identification, verification and cohort selection.
2. Official domain inventory creation.
3. Certificate Transparency collection.
4. DNS resolution and IP extraction.
5. ASN and routing enrichment.
6. Shodan InternetDB metadata collection.
7. CVE extraction and NVD enrichment.
8. CVE configuration and version-evidence correlation.
9. CISA KEV and EPSS enrichment.
10. Company-level and company-size-level comparative analysis.
11. Collection coverage, shared-IP and risk assessment.
12. Dashboard and academic report generation.

## Pipeline Execution and Reproducibility

The research workflow consists of two distinct stages:

### 1. Initial data collection and correlation

The initial datasets are produced through the individual collection and analysis scripts:

1. Certificate Transparency and subdomain discovery.
2. DNS resolution and IP extraction.
3. ASN and routing enrichment.
4. Shodan InternetDB metadata collection.
5. CVE extraction and NVD enrichment.
6. CVE configuration and version-evidence correlation.

These initial collection stages are not orchestrated by `run_complete_pipeline.py`. Their generated datasets must be available before downstream processing.

### 2. Post-collection processing and report generation

The master script `run_complete_pipeline.py` processes existing research datasets and performs:

- DNS security and CNAME target analysis.
- Certificate metadata collection (unless skipped).
- CISA KEV and FIRST EPSS enrichment.
- Risk prioritization.
- Research exports and company profile generation.
- Automated PDF, DOCX and PowerPoint generation.

Run the downstream pipeline with:

```cmd
python run_complete_pipeline.py --skip-certificates
```

This skips certificate collection but does not disable KEV or EPSS enrichment. Those tasks may access external sources.

To allow certificate collection, run:

```cmd
python run_complete_pipeline.py
```

Certificate collection uses a daily request budget and may produce incomplete coverage when that budget or source availability limits collection.

Pipeline execution logs and task statuses are saved under `logs/`. A successful pipeline execution does not imply that every external data source returned complete observations.



## Research Dataset and Key Findings

The following figures are taken from the generated academic deliverables metrics and final CVE correlation dataset.

| Metric | Result |
|---|---:|
| Selected companies | 35 |
| Large companies | 20 |
| Mid-sized companies | 15 |
| DNS observations | 9,527 |
| Inventoried global IP addresses | 1,938 |
| Shared IP addresses | 74 |
| IP-CVE observations | 871 |
| Distinct CVEs in correlation | 579 |
| CVE-linked IP addresses | 34 |
| Certificate observations | 6,948 |
| Companies represented in certificate observations | 33 |
| Companies with successful certificate collections | 30 |
| CISA KEV matches | 6 |
| EPSS records | 579 |

### CVE Evidence Classification

The 871 IP-CVE observations are classified as follows:

| Evidence classification | Observations |
|---|---:|
| CONFIGURATION_MATCH_CANDIDATE | 768 |
| NO_MATCH | 79 |
| CONFIGURATION_NOT_SATISFIED | 15 |
| NEEDS_MANUAL_REVIEW | 9 |
| **Total** | **871** |

A configuration-match candidate indicates that available product, version or configuration evidence warrants further assessment. It does not establish that a company is vulnerable.

## Interactive Dashboard

The project includes a Streamlit dashboard with research visualisations and analytical sections.

Launch it locally using:

```bash
streamlit run dashboard/app.py
```

### Dashboard Demo Video

Watch the 3-minute demonstration of the interactive Streamlit dashboard:

[▶ Watch Dashboard Demo](demo/dashboard-demo-compressed.mp4)


## Installation and Execution

### 1. Clone the repository

```bash
git clone https://github.com/adwithareddy14/IT-Attack-Surface-Discovery.git
cd IT-Attack-Surface-Discovery
```

### 2. Create and activate a virtual environment

Windows:

```cmd
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install dependencies

```cmd
pip install -r requirements.txt
```

### 4. Launch the dashboard

```cmd
streamlit run dashboard/app.py
```

The dashboard uses the project datasets available in the repository. Data collection scripts are provided for research reproducibility; external source availability and collection limits may affect future collection results.

## Repository Structure

```text
IT-Attack-Surface-Discovery/
|
|-- data/
|   |-- raw/
|   |-- processed/
|
|-- dashboard/
|   |-- app.py
|   |-- advanced_pages.py
|
|-- docs/
|   |-- ethical_guidelines.md
|   |-- project_scope.md
|   |-- risk_prioritization_methodology.md
|
|-- reports/
|   |-- exports/
|   |-- company_profiles/
|   |-- Passive_OSINT_Final_Academic_Report.pdf
|   |-- Passive_OSINT_Attack_Surface_Assessment_Report.pdf
|
|-- scripts/
|-- src/
|   |-- analysis/
|   |-- collection/
|   |-- correlation/
|
|-- tests/
|-- requirements.txt
|-- .env.example
|-- .gitignore
|-- README.md
```

## Reports and Documentation

- [Final Academic Project Report](reports/Passive_OSINT_Final_Academic_Report.pdf)
- [Attack Surface Assessment Report](reports/Passive_OSINT_Attack_Surface_Assessment_Report.pdf)
- [Research Data Exports](reports/exports/)
- [Project Scope](docs/project_scope.md)
- [Ethical Guidelines](docs/ethical_guidelines.md)
- [Risk Prioritization Methodology](docs/risk_prioritization_methodology.md)

## Project Status

The project includes:

- 35-company cohort verification and domain inventory.
- Certificate Transparency collection and coverage analysis.
- DNS, ASN and Shodan enrichment.
- CVE extraction, NVD enrichment and evidence correlation.
- CISA KEV and EPSS enrichment.
- Company-level and company-size-level comparative analysis.
- Shared-IP analysis and risk prioritisation.
- Security-framework mapping and research documentation.
- Interactive Streamlit dashboard.
- Automated validation tests.
- Academic and security assessment PDF reports.
- CSV and JSON research exports.

## Ethical Considerations

This project is restricted to passive research using publicly accessible information and permitted lookup methods.

It does not perform active scanning, network probing, vulnerability scanning, exploitation, authentication attempts or intrusive verification against company infrastructure.

Missing observations are not interpreted as zero exposure. IP associations do not independently establish ownership, and CVE correlations are not presented as confirmed vulnerabilities.

See [Ethical Guidelines](docs/ethical_guidelines.md) and [Project Scope](docs/project_scope.md).

## Limitations

- Public data sources may have rate limits, incomplete historical coverage or unavailable records.
- Certificate Transparency observations do not establish current asset ownership or operational status.
- DNS and IP associations may include shared hosting, cloud infrastructure or third-party services.
- Shodan results represent indexed observations and may not reflect current service configurations.
- CVE applicability requires validation of product versions, configurations and deployment context.
- The findings represent observations collected during the research period and are not a comprehensive security assessment.

## Disclaimer

This project is intended for academic research and educational purposes. The findings represent publicly observable information collected during the research period and should not be interpreted as a comprehensive assessment of any organisation's security posture.