
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
from advanced_pages import render_advanced_page


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Indian IT Attack Surface Analysis",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "processed"


# --------------------------------------------------
# DATA LOADING
# --------------------------------------------------

@st.cache_data
def load_csv(filename):
    path = DATA / filename
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path)


cohort = load_csv("final_cohort.csv")
comparison = load_csv("company_comparison.csv")
findings = load_csv("company_findings.csv")
severity = load_csv("company_severity.csv")
comparative = load_csv("comparative_findings.csv")
severity_analysis = load_csv("severity_analysis.csv")
coverage = load_csv("collection_coverage.csv")
ct_coverage = load_csv("combined_ct_coverage.csv")
shared_ips = load_csv("shared_ip_inventory.csv")
shared_summary = load_csv("shared_ip_summary.csv")
risk_register = load_csv("risk_register.csv")
framework = load_csv("framework_mapping.csv")
research_summary = load_csv("research_summary.csv")


def metric_value(name, default=0):
    if research_summary.empty:
        return default

    result = research_summary.loc[
        research_summary["metric"] == name, "value"
    ]

    if result.empty:
        return default

    try:
        return float(str(result.iloc[0]).replace(",", ""))
    except (ValueError, TypeError):
        return default


def number(value):
    try:
        return f"{float(value):,.0f}"
    except (ValueError, TypeError):
        return "N/A"


def show_table(df, height=450):
    if df.empty:
        st.info("No records available.")
    else:
        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
            height=height,
        )


def numeric_columns(df, columns):
    for col in columns:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    return df


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ Indian IT Companies — Attack Surface Analysis")

st.markdown(
    """
    **Passive OSINT-Based Attack Surface Discovery and
    Comparative Security Analysis**

    Research dashboard covering 35 selected Indian IT companies
    using publicly available Certificate Transparency, DNS,
    RIPEstat, Shodan InternetDB and NVD information.
    """
)

st.caption(
    "Research tool | Passive public-data analysis | "
    "No active vulnerability scanning"
)

st.divider()


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Dashboard Section",
    [
        "Overview",
        "Company Explorer",
        "Large vs Mid-sized",
        "CVE & Severity Analysis",
        "Collection Coverage",
        "Shared IP Analysis",
        "Risk Register",
        "Framework Mapping",
        "Certificate Analysis",
        "KEV & EPSS Analysis",
        "Risk Prioritization",
        "Research Data",
    ],
)

st.sidebar.divider()
st.sidebar.caption("Research cohort: 35 companies")
st.sidebar.caption("20 Large | 15 Mid-sized")


# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    st.header("Research Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Selected Companies",
        number(metric_value("Selected companies")),
    )

    c2.metric(
        "Unique Global IPs",
        number(metric_value("Unique global IPs in ASN dataset")),
    )

    c3.metric(
        "Shared IPs",
        number(metric_value("Shared IPs")),
    )

    c4.metric(
        "IP-CVE Observations",
        number(metric_value("IP-CVE observations")),
    )

    st.subheader("Collection and Analysis")

    a, b, c, d = st.columns(4)

    a.metric(
        "CT Company-DNS Pairs",
        number(metric_value("CT company-DNS pairs")),
    )

    b.metric(
        "DNS Observations",
        number(metric_value("DNS observations")),
    )

    c.metric(
        "Distinct CVEs",
        number(metric_value("Distinct CVEs in Shodan inventory")),
    )

    d.metric(
        "NVD-Enriched CVEs",
        number(metric_value("Distinct CVEs enriched from NVD")),
    )

    st.divider()

    st.subheader("CVE Evidence Classification")

    evidence_metrics = {
        "Configuration Match Candidates": metric_value(
            "Configuration-match candidates"
        ),
        "Manual Review": metric_value(
            "Manual-review observations"
        ),
        "No Match": metric_value(
            "No-match observations"
        ),
        "Configuration Not Satisfied": metric_value(
            "Configuration-not-satisfied observations"
        ),
    }

    evidence_df = pd.DataFrame(
        list(evidence_metrics.items()),
        columns=["Evidence Category", "Observations"],
    )

    fig = px.bar(
        evidence_df,
        x="Evidence Category",
        y="Observations",
        color="Evidence Category",
        text="Observations",
        title="IP-CVE Evidence Classification",
    )

    st.plotly_chart(fig, use_container_width=True)

    st.warning(
        "Configuration-match candidates are not confirmed "
        "vulnerabilities. Product identity, version, configuration "
        "and applicability require further validation."
    )

    st.subheader("Company Size Distribution")

    if not cohort.empty and "size_category" in cohort.columns:
        size_df = (
            cohort["size_category"]
            .value_counts()
            .rename_axis("Company Size")
            .reset_index(name="Companies")
        )

        fig = px.pie(
            size_df,
            names="Company Size",
            values="Companies",
            hole=0.45,
        )

        st.plotly_chart(fig, use_container_width=True)


# --------------------------------------------------
# COMPANY EXPLORER
# --------------------------------------------------

elif page == "Company Explorer":

    st.header("Company Explorer")

    if comparison.empty:
        st.error("Company comparison dataset is unavailable.")
    else:
        company_options = comparison[
            ["company_id", "current_legal_name"]
        ].drop_duplicates()

        company_options["display"] = (
            company_options["company_id"]
            + " — "
            + company_options["current_legal_name"]
        )

        selected = st.selectbox(
            "Select a company",
            company_options["display"].tolist(),
        )

        selected_id = selected.split(" — ")[0]

        row = comparison[
            comparison["company_id"] == selected_id
        ].iloc[0]

        st.subheader(row["current_legal_name"])

        st.write(
            f"**Company ID:** {selected_id}  |  "
            f"**Category:** {row['size_category']}"
        )

        st.write(
            f"**Domain:** {row['official_domain']}"
        )

        x1, x2, x3, x4 = st.columns(4)

        x1.metric(
            "DNS Names",
            number(row.get("combined_unique_dns_names", 0)),
        )

        x2.metric(
            "Global IP Associations",
            number(row.get("asn_unique_ips", 0)),
        )

        x3.metric(
            "Shodan Successful IPs",
            number(row.get("shodan_success_ips", 0)),
        )

        x4.metric(
            "CVE Observations",
            number(row.get("company_ip_cve_observations", 0)),
        )

        st.divider()

        st.subheader("Infrastructure and Discovery")

        metrics = [
            "certspotter_records",
            "ctlogs_records",
            "dns_observation_rows",
            "dns_successful_records",
            "dns_unique_ip_values",
            "asn_unique_origin_asns",
            "shodan_no_data_ips",
            "shodan_ips_with_ports",
            "shodan_ips_with_cpes",
        ]

        available = [m for m in metrics if m in comparison.columns]

        profile = pd.DataFrame({
            "Metric": available,
            "Value": [row[m] for m in available],
        })

        show_table(profile, 350)

        st.subheader("CVE Severity")

        company_sev = severity[
            severity["company_id"] == selected_id
        ]

        if not company_sev.empty:
            sev_cols = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

            sev_row = company_sev.iloc[0]

            sev_data = pd.DataFrame({
                "Severity": sev_cols,
                "Observations": [
                    pd.to_numeric(
                        sev_row.get(col, 0), errors="coerce"
                    ) or 0
                    for col in sev_cols
                ],
            })

            fig = px.bar(
                sev_data,
                x="Severity",
                y="Observations",
                color="Severity",
                text="Observations",
                title="Company CVE Severity Observations",
            )

            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Evidence Classification")

            evidence_cols = [
                "CONFIGURATION_MATCH_CANDIDATE",
                "CONFIGURATION_NOT_SATISFIED",
                "NEEDS_MANUAL_REVIEW",
                "NO_MATCH",
            ]

            ev_data = pd.DataFrame({
                "Classification": evidence_cols,
                "Observations": [
                    pd.to_numeric(
                        sev_row.get(col, 0), errors="coerce"
                    ) or 0
                    for col in evidence_cols
                ],
            })

            fig = px.bar(
                ev_data,
                x="Classification",
                y="Observations",
                color="Classification",
                title="CVE Evidence Status",
            )

            st.plotly_chart(fig, use_container_width=True)

            st.caption(
                str(sev_row.get("cve_observation_status", ""))
            )

        if selected_id == "C020":
            st.warning(
                "OFSS uses the Oracle parent-company domain. "
                "Oracle observations are not attributed to OFSS "
                "without separate ownership evidence."
            )


# --------------------------------------------------
# LARGE VS MID-SIZED
# --------------------------------------------------

elif page == "Large vs Mid-sized":

    st.header("Comparative Company Analysis")

    if comparative.empty:
        st.info("Comparative dataset unavailable.")
    else:
        show_table(comparative)

        chart_fields = {
            "DNS Names": "dns_names",
            "Global IP Associations": "company_global_ip_associations",
            "Successful Shodan Associations":
                "shodan_successful_ip_associations",
            "CVE Observations": "ip_cve_observations",
            "Configuration Match Candidates":
                "configuration_match_candidates",
        }

        for label, column in chart_fields.items():

            if column not in comparative.columns:
                continue

            chart_data = comparative[
                ["size_category", column]
            ].copy()

            chart_data[column] = pd.to_numeric(
                chart_data[column], errors="coerce"
            )

            fig = px.bar(
                chart_data,
                x="size_category",
                y=column,
                color="size_category",
                text=column,
                title=label + " by Company Size",
            )

            st.plotly_chart(fig, use_container_width=True)

    st.caption(
        "Company-IP associations may count shared IP addresses "
        "more than once. They are not equivalent to unique "
        "infrastructure owned by each group."
    )


# --------------------------------------------------
# CVE AND SEVERITY
# --------------------------------------------------

elif page == "CVE & Severity Analysis":

    st.header("CVE and Severity Analysis")

    if severity.empty:
        st.warning("Severity dataset unavailable.")
    else:
        severity_columns = [
            "CRITICAL", "HIGH", "MEDIUM", "LOW"
        ]

        severity_data = severity.copy()

        severity_data = numeric_columns(
            severity_data, severity_columns
        )

        totals = (
            severity_data[severity_columns]
            .sum()
            .reset_index()
        )

        totals.columns = ["Severity", "Observations"]

        fig = px.bar(
            totals,
            x="Severity",
            y="Observations",
            color="Severity",
            text="Observations",
            title="Severity Distribution",
        )

        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Company-Level Severity")

        selected_size = st.selectbox(
            "Filter by company size",
            ["All", "Large", "Mid-sized"],
        )

        filtered = severity_data.copy()

        if selected_size != "All":
            filtered = filtered[
                filtered["size_category"] == selected_size
            ]

        filtered = filtered.sort_values(
            "high_critical_observations",
            ascending=False,
        )

        show_table(
            filtered[
                [
                    "company_id",
                    "current_legal_name",
                    "size_category",
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "LOW",
                    "high_critical_observations",
                    "cve_observation_status",
                ]
            ]
        )

    if not severity_analysis.empty:
        st.subheader("Severity by Evidence Status")

        fig = px.bar(
            severity_analysis,
            x="severity",
            y="ip_cve_observations",
            color="evidence_status",
            barmode="stack",
            facet_col="size_category",
            title="CVE Observations by Severity and Evidence",
        )

        st.plotly_chart(fig, use_container_width=True)

    st.warning(
        "CVSS severity describes the severity assigned to a CVE. "
        "It does not establish that the affected product is present "
        "or vulnerable on a particular company asset."
    )


# --------------------------------------------------
# COLLECTION COVERAGE
# --------------------------------------------------

elif page == "Collection Coverage":

    st.header("Collection Coverage")

    st.subheader("Company-Level Collection Summary")

    if not coverage.empty:
        show_table(coverage, 550)

    st.subheader("Certificate Transparency Coverage")

    if not ct_coverage.empty:
        show_table(ct_coverage, 500)

        if {
            "certspotter_status",
            "ctlogs_status",
        }.issubset(ct_coverage.columns):

            st.write("Cert Spotter Status")

            cert_counts = (
                ct_coverage["certspotter_status"]
                .value_counts()
                .reset_index()
            )

            cert_counts.columns = ["Status", "Companies"]

            fig = px.bar(
                cert_counts,
                x="Status",
                y="Companies",
                color="Status",
                text="Companies",
            )

            st.plotly_chart(fig, use_container_width=True)

            st.write("CTLogs Status")

            ct_counts = (
                ct_coverage["ctlogs_status"]
                .value_counts()
                .reset_index()
            )

            ct_counts.columns = ["Status", "Companies"]

            fig = px.bar(
                ct_counts,
                x="Status",
                y="Companies",
                color="Status",
                text="Companies",
            )

            st.plotly_chart(fig, use_container_width=True)

    st.info(
        "Rate limits, unattempted collection, page limits, "
        "DNS failures and no-data responses represent collection "
        "limitations. They must not be interpreted as zero exposure."
    )


# --------------------------------------------------
# SHARED IP ANALYSIS
# --------------------------------------------------

elif page == "Shared IP Analysis":

    st.header("Shared Infrastructure Analysis")

    if not shared_summary.empty:
        st.subheader("Summary")
        show_table(shared_summary)

    if not shared_ips.empty:
        st.subheader("Shared IP Inventory")

        filter_shared = st.checkbox(
            "Show only IPs associated with multiple companies",
            value=True,
        )

        display_ips = shared_ips.copy()

        if (
            filter_shared
            and "associated_company_count" in display_ips.columns
        ):
            display_ips["associated_company_count"] = pd.to_numeric(
                display_ips["associated_company_count"],
                errors="coerce",
            )

            display_ips = display_ips[
                display_ips["associated_company_count"] > 1
            ]

        show_table(display_ips, 550)

        st.download_button(
            "Download displayed IP inventory",
            display_ips.to_csv(index=False).encode("utf-8"),
            file_name="shared_ip_inventory.csv",
            mime="text/csv",
        )

    st.warning(
        "Shared IP associations can arise from hosting providers, "
        "cloud platforms, CDNs or other shared infrastructure. "
        "They do not independently prove common ownership."
    )


# --------------------------------------------------
# RISK REGISTER
# --------------------------------------------------

elif page == "Risk Register":

    st.header("Research Risk Register")

    if risk_register.empty:
        st.info("Risk register unavailable.")
    else:
        show_table(risk_register, 550)

        if "priority" in risk_register.columns:
            priority_counts = (
                risk_register["priority"]
                .value_counts()
                .reset_index()
            )

            priority_counts.columns = ["Priority", "Risks"]

            fig = px.bar(
                priority_counts,
                x="Priority",
                y="Risks",
                color="Priority",
                text="Risks",
                title="Research Risks by Priority",
            )

            st.plotly_chart(fig, use_container_width=True)


# --------------------------------------------------
# FRAMEWORK MAPPING
# --------------------------------------------------

elif page == "Framework Mapping":

    st.header("Cybersecurity Framework Mapping")

    if framework.empty:
        st.info("Framework mapping unavailable.")
    else:
        frameworks = sorted(
            framework["framework"].dropna().unique()
        )

        selected_framework = st.selectbox(
            "Select Framework",
            ["All"] + frameworks,
        )

        display_framework = framework.copy()

        if selected_framework != "All":
            display_framework = display_framework[
                display_framework["framework"]
                == selected_framework
            ]

        show_table(display_framework, 550)

    st.warning(
        "These are thematic research mappings, not compliance "
        "certifications or evidence that any selected company "
        "implements the mapped controls."
    )


# --------------------------------------------------
# RESEARCH DATA
# --------------------------------------------------

elif page == "Research Data":

    st.header("Research Summary and Data Downloads")

    if not research_summary.empty:
        st.subheader("Research Metrics")
        show_table(research_summary, 500)

    downloadable = {
        "Company Comparison": comparison,
        "Company Findings": findings,
        "Company Severity": severity,
        "Collection Coverage": coverage,
        "CT Coverage": ct_coverage,
        "Comparative Findings": comparative,
        "Severity Analysis": severity_analysis,
        "Risk Register": risk_register,
        "Framework Mapping": framework,
    }

    st.subheader("Download Research Datasets")

    for label, df in downloadable.items():

        if df.empty:
            continue

        st.download_button(
            f"Download {label}",
            df.to_csv(index=False).encode("utf-8"),
            file_name=label.lower().replace(" ", "_") + ".csv",
            mime="text/csv",
            key="download_" + label,
        )


# --------------------------------------------------

elif page in ("Certificate Analysis", "KEV & EPSS Analysis", "Risk Prioritization"):
    render_advanced_page(page)

# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "Passive OSINT research dashboard | "
    "Data reflects the available collection and analysis outputs. "
    "Missing observations do not establish absence of exposure."
)
