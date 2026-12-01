
# Passive OSINT-Based Attack Surface Discovery and Comparative Analysis of 30 Indian IT Companies

## Overview

This project aims to develop a Python-based framework for discovering, collecting, organising and analysing publicly observable digital assets associated with 30 selected Indian IT companies using passive Open Source Intelligence (OSINT) techniques.

The research focuses on understanding publicly visible attack surface information and comparing observations across the selected companies.

## Research Objectives

- Identify and verify official company domains.
- Discover publicly recorded subdomains.
- Collect publicly available DNS information.
- Examine public IP associations.
- Analyse SSL/TLS certificate metadata.
- Gather publicly indexed service and technology information where available.
- Explore potential CVE correlations.
- Perform comparative statistical analysis.
- Develop an interactive research dashboard.

## Technology Stack

- Python
- Pandas
- Requests
- dnspython
- tldextract
- Plotly
- Streamlit
- Git and GitHub

## Data Sources

Potential sources include:

- Certificate Transparency databases
- Public DNS records
- RDAP
- Censys
- Shodan
- National Vulnerability Database (NVD)

Source availability and usage restrictions will be considered during implementation.

## Project Structure

```text
IT-Attack-Surface-Discovery/
├── dashboard/
├── data/
│   ├── raw/
│   ├── processed/
│   └── sample/
├── docs/
├── logs/
├── reports/
├── src/
│   ├── analysis/
│   ├── cleaning/
│   ├── collection/
│   ├── correlation/
│   └── utils/
├── tests/
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Ethical Considerations

This project is restricted to publicly accessible information and permitted passive OSINT techniques.

It does not involve unauthorised scanning, exploitation, brute force, authentication bypass or disruption of third-party systems.

CVE correlations will not be presented as confirmed vulnerabilities without sufficient evidence.

See [Ethical Guidelines](docs/ethical_guidelines.md).

## Research Scope

See [Project Scope](docs/project_scope.md).

## Project Status

Currently in the initial environment setup and project foundation phase.

## Disclaimer

This project is intended for academic research and educational purposes.
