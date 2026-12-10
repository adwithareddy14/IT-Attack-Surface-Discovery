# Risk Prioritization Methodology

Generated: 2026-12-09T16:33:36.433407+00:00

## Purpose

This stage combines passive Shodan/NVD IP-CVE correlation observations
with CISA Known Exploited Vulnerabilities (KEV) catalog membership and
FIRST Exploit Prediction Scoring System (EPSS) scores.

It creates an IP-CVE review dataset and a company-level summary.

## Inputs

- `data/processed/ip_cve_correlation.csv`
- `data/processed/cisa_kev_enrichment.csv`
- `data/processed/epss_enrichment.csv`
- `data/processed/shared_ip_inventory.csv`
- `data/processed/final_cohort.csv`

## Evidence interpretation

A `CONFIGURATION_MATCH_CANDIDATE` means the observed CPE data matched
the evaluated NVD configuration criteria. It is not proof that the
company operates the affected component or that the vulnerability
is exploitable on the observed asset.

`NEEDS_MANUAL_REVIEW`, `CONFIGURATION_NOT_SATISFIED`, and `NO_MATCH`
remain separate evidence outcomes.

CISA KEV membership is a known-exploitation signal at the CVE level.
It does not prove exploitation of a company-associated IP.

EPSS is a probability estimate, not evidence that exploitation
occurred. Scores are retained as continuous values.

## Review priority rules

The following labels prioritize further investigation:

| Label | Rule |
|---|---|
| P1_KEV_CANDIDATE | Configuration-match candidate and CVE is listed in CISA KEV |
| P2_HIGH_EPSS_CANDIDATE | Configuration-match candidate and EPSS >= 0.50, but not P1 |
| P3_CONFIGURATION_CANDIDATE | Other configuration-match candidates |
| P4_MANUAL_REVIEW | Evidence status is NEEDS_MANUAL_REVIEW |
| P5_NO_CURRENT_CONFIGURATION_MATCH | NO_MATCH or CONFIGURATION_NOT_SATISFIED |
| NO_INDEXED_CVE_OBSERVATIONS | No IP-CVE observations were present for the cohort company |

The EPSS 0.50 threshold is an operational
research triage threshold selected for this project. It is not an
official FIRST risk category or universal security threshold.

CVSS severity, KEV membership, EPSS probability and configuration
evidence are kept as separate fields. No arbitrary weighted score
is calculated.

## Company aggregation

The company dataset retains all companies in `final_cohort.csv`,
including companies without indexed CVE observations.

Observation counts represent IP-CVE records. Unique CVE counts
deduplicate CVE identifiers within each company. The same CVE may
appear on multiple IPs and therefore contribute multiple
IP-CVE observations.

Shared-IP attribution is retained as a separate field. Current
cross-checks found no shared-IP-associated observations among the
existing IP-CVE correlation records.

## Outputs

- `data/processed/ip_cve_risk_prioritization.csv`
- `data/processed/company_risk_prioritization.csv`

## Important limitations

1. Shodan InternetDB data are indexed observations and may be stale.
2. CPE observations do not independently prove component ownership.
3. Configuration-match candidates are not confirmed vulnerabilities.
4. KEV and EPSS signals do not prove company compromise.
5. Missing indexed observations do not mean absence of exposure.
6. Shared cloud/CDN infrastructure may complicate attribution.
7. Results are intended for passive research triage, not certification
   or a definitive security rating.
