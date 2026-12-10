
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st


# ==================================================
# PATHS AND DATA LOADING
# ==================================================

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"


@st.cache_data
def load_data(path_string):
    path = Path(path_string)

    if not path.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(path, low_memory=False)
    except Exception as error:
        st.warning(f"Could not load {path.name}: {error}")
        return pd.DataFrame()


def processed(filename):
    return load_data(str(PROCESSED / filename))


def raw(filename):
    return load_data(str(RAW / filename))


def show_table(df, height=400):
    if df.empty:
        st.info("No records available.")
        return

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        height=height,
    )


def download_csv(df, label, filename, key):
    if not df.empty:
        st.download_button(
            label=f"Download {label} CSV",
            data=df.to_csv(index=False).encode("utf-8-sig"),
            file_name=filename,
            mime="text/csv",
            key=key,
        )


def safe_number(df, column):
    if column not in df.columns:
        return pd.Series(dtype="float64")

    return pd.to_numeric(df[column], errors="coerce")


def metric_count(df, column, value):
    if df.empty or column not in df.columns:
        return 0

    return int((df[column].astype(str) == str(value)).sum())


# ==================================================
# CERTIFICATE ANALYSIS
# ==================================================

def certificate_page():
    st.header("Certificate Transparency and Certificate Analysis")

    st.markdown(
        """
        Passive certificate metadata observations collected from
        Certificate Transparency data through CTLogs.dev.

        This section presents certificate-list metadata, collection
        coverage, issuers, key algorithms and validity dates.
        """
    )

    certificates = raw("certificate_metadata_observations.csv")
    status = processed("certificate_collection_status.csv")
    cohort = processed("final_cohort.csv")

    if certificates.empty and status.empty:
        st.warning("Certificate datasets are not available.")
        return

    total_records = len(certificates)

    represented = (
        certificates["company_id"].nunique()
        if not certificates.empty and "company_id" in certificates.columns
        else 0
    )

    successful = metric_count(
        status,
        "collection_status",
        "SUCCESS",
    )

    details_collected = (
        int(safe_number(status, "details_collected").fillna(0).sum())
        if not status.empty
        else 0
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Certificate observations", f"{total_records:,}")
    col2.metric("Companies represented", represented)
    col3.metric("Successful list collections", successful)
    col4.metric("Full details collected", f"{details_collected:,}")

    st.divider()

    # Coverage assessment
    st.subheader("Certificate Collection Coverage")

    if not cohort.empty and not status.empty:
        expected_ids = set(cohort["company_id"].astype(str))
        available_ids = set(status["company_id"].astype(str))

        missing_ids = sorted(expected_ids - available_ids)

        if "collection_status" in status.columns:
            st.plotly_chart(
                px.histogram(
                    status,
                    x="collection_status",
                    title="Certificate Collection Status",
                    text_auto=True,
                ),
                use_container_width=True,
            )

        if missing_ids:
            st.warning(
                "Companies absent from the certificate status file: "
                + ", ".join(missing_ids)
            )

        coverage_columns = [
            column for column in [
                "company_id",
                "company_name",
                "root_domain",
                "collection_status",
                "pages_collected",
                "certificates_collected",
                "details_collected",
                "error",
            ]
            if column in status.columns
        ]

        show_table(status[coverage_columns])

    # Certificate metadata analysis
    if not certificates.empty:

        st.divider()
        st.subheader("Certificate Observations by Company")

        if "company_name" in certificates.columns:
            company_counts = (
                certificates.groupby("company_name")
                .size()
                .reset_index(name="certificate_observations")
                .sort_values("certificate_observations", ascending=False)
            )

            st.plotly_chart(
                px.bar(
                    company_counts,
                    x="company_name",
                    y="certificate_observations",
                    title="Certificate Observations by Company",
                ),
                use_container_width=True,
            )

        # Issuer analysis
        if "issuer" in certificates.columns:
            st.subheader("Certificate Issuers")

            issuer_counts = (
                certificates["issuer"]
                .fillna("Unknown")
                .value_counts()
                .head(10)
                .rename_axis("issuer")
                .reset_index(name="observations")
            )

            st.plotly_chart(
                px.bar(
                    issuer_counts,
                    x="observations",
                    y="issuer",
                    orientation="h",
                    title="Top 10 Certificate Issuers",
                ),
                use_container_width=True,
            )

        # Key algorithm analysis
        if "key_algo" in certificates.columns:
            st.subheader("Public Key Algorithms")

            algorithm_counts = (
                certificates["key_algo"]
                .fillna("Unknown")
                .value_counts()
                .rename_axis("key_algorithm")
                .reset_index(name="observations")
            )

            st.plotly_chart(
                px.pie(
                    algorithm_counts,
                    names="key_algorithm",
                    values="observations",
                    title="Observed Certificate Key Algorithms",
                ),
                use_container_width=True,
            )

        # Expiry analysis
        if "not_after" in certificates.columns:
            st.subheader("Certificate Validity")

            expiry = certificates.copy()
            expiry["not_after"] = pd.to_datetime(
                expiry["not_after"],
                errors="coerce",
                utc=True,
            )

            current_time = pd.Timestamp.now(tz="UTC")

            expired = int(
                (expiry["not_after"] < current_time).sum()
            )

            next_30 = int(
                (
                    (expiry["not_after"] >= current_time)
                    & (
                        expiry["not_after"]
                        <= current_time + pd.Timedelta(days=30)
                    )
                ).sum()
            )

            next_90 = int(
                (
                    (expiry["not_after"] >= current_time)
                    & (
                        expiry["not_after"]
                        <= current_time + pd.Timedelta(days=90)
                    )
                ).sum()
            )

            a, b, c = st.columns(3)
            a.metric("Expired observations", expired)
            b.metric("Expiring within 30 days", next_30)
            c.metric("Expiring within 90 days", next_90)

            st.caption(
                "Counts are based on collected certificate observations. "
                "Repeated observations may represent separate records."
            )

        # Raw observations
        st.subheader("Certificate Metadata Records")

        preferred = [
            "company_id",
            "company_name",
            "root_domain",
            "certificate_id",
            "matched_domain",
            "matched_names",
            "not_before",
            "not_after",
            "issuer",
            "key_algo",
            "san_count",
            "source",
        ]

        columns = [
            column for column in preferred
            if column in certificates.columns
        ]

        show_table(certificates[columns], height=450)

        download_csv(
            certificates,
            "Certificate Observations",
            "certificate_metadata_observations.csv",
            "download_certificate_observations",
        )

    if details_collected == 0:
        st.warning(
            "Full certificate-detail retrieval and complete SAN extraction "
            "are still pending. The current dataset contains certificate-list "
            "metadata, not complete certificate detail records."
        )


# ==================================================
# KEV AND EPSS ANALYSIS
# ==================================================

def kev_epss_page():
    st.header("CISA KEV and FIRST EPSS Analysis")

    st.markdown(
        """
        CVE-level enrichment using the CISA Known Exploited
        Vulnerabilities catalog and FIRST Exploit Prediction
        Scoring System.
        """
    )

    kev = processed("cisa_kev_enrichment.csv")
    epss = processed("epss_enrichment.csv")

    if kev.empty or epss.empty:
        st.warning("KEV or EPSS enrichment data is unavailable.")
        return

    if "cve_id" not in kev.columns or "cve_id" not in epss.columns:
        st.error("CVE identifier column is missing.")
        return

    kev["cve_id"] = kev["cve_id"].astype(str).str.strip().str.upper()
    epss["cve_id"] = epss["cve_id"].astype(str).str.strip().str.upper()

    kev["is_kev"] = (
        kev["is_kev"].astype(str).str.lower().isin(["true", "1", "yes"])
    )

    epss["epss_score"] = pd.to_numeric(
        epss["epss_score"],
        errors="coerce",
    )

    epss["epss_percentile"] = pd.to_numeric(
        epss["epss_percentile"],
        errors="coerce",
    )

    combined = kev.merge(
        epss,
        on="cve_id",
        how="left",
        suffixes=("_kev", "_epss"),
        validate="one_to_one",
    )

    total = combined["cve_id"].nunique()
    kev_count = int(combined["is_kev"].sum())
    mean_score = combined["epss_score"].mean()
    high_epss = int(
        (combined["epss_score"] >= 0.50).sum()
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Unique CVEs", f"{total:,}")
    col2.metric("CISA KEV matches", kev_count)
    col3.metric(
        "Mean EPSS",
        f"{mean_score:.2%}" if pd.notna(mean_score) else "N/A",
    )
    col4.metric("EPSS >= 0.50", high_epss)

    st.caption(
        "EPSS >= 0.50 is this project's operational review threshold, "
        "not an official FIRST risk category."
    )

    st.divider()

    # EPSS distribution
    st.subheader("EPSS Score Distribution")

    scored = combined.dropna(subset=["epss_score"])

    if not scored.empty:
        st.plotly_chart(
            px.histogram(
                scored,
                x="epss_score",
                nbins=30,
                title="Distribution of EPSS Scores",
            ),
            use_container_width=True,
        )

        st.subheader("Highest EPSS Scores")

        top_epss = scored.nlargest(20, "epss_score")

        display_columns = [
            column for column in [
                "cve_id",
                "epss_score",
                "epss_percentile",
                "is_kev",
                "vendor_project",
                "product",
                "severity",
            ]
            if column in top_epss.columns
        ]

        show_table(top_epss[display_columns])

    # KEV findings
    st.divider()
    st.subheader("CISA Known Exploited Vulnerabilities")

    kev_matches = combined[combined["is_kev"]].copy()

    if kev_matches.empty:
        st.info("No KEV matches were found.")
    else:
        display_columns = [
            column for column in [
                "cve_id",
                "vendor_project",
                "product",
                "date_added",
                "due_date",
                "known_ransomware_campaign_use",
                "epss_score",
                "epss_percentile",
            ]
            if column in kev_matches.columns
        ]

        show_table(
            kev_matches[display_columns].sort_values(
                "epss_score",
                ascending=False,
            )
        )

    download_csv(
        combined,
        "Combined KEV and EPSS",
        "kev_epss_combined.csv",
        "download_kev_epss",
    )

    st.info(
        "KEV membership and EPSS scores are CVE-level signals. "
        "They do not establish exploitation or compromise of a company."
    )


# ==================================================
# RISK PRIORITIZATION
# ==================================================

def risk_page():
    st.header("Company Risk Prioritization")

    st.markdown(
        """
        Evidence-based review priorities using IP-CVE observations,
        CVSS severity, CISA KEV membership, FIRST EPSS scores,
        and configuration-match evidence.
        """
    )

    company = processed("company_risk_prioritization.csv")
    ip_risk = processed("ip_cve_risk_prioritization.csv")
    summary = processed("risk_register.csv")

    if company.empty or ip_risk.empty:
        st.warning("Risk-prioritization datasets are unavailable.")
        return

    # Company metrics
    total_companies = company["company_id"].nunique()

    with_cves = 0
    without_cves = 0

    if "data_status" in company.columns:
        without_cves = int(
            (
                company["data_status"]
                == "NO_INDEXED_CVE_OBSERVATIONS"
            ).sum()
        )

        with_cves = total_companies - without_cves

    p1_count = int(
        (
            ip_risk["ip_cve_review_priority"]
            == "P1_KEV_CANDIDATE"
        ).sum()
    )

    p2_count = int(
        (
            ip_risk["ip_cve_review_priority"]
            == "P2_HIGH_EPSS_CANDIDATE"
        ).sum()
    )

    a, b, c, d = st.columns(4)

    a.metric("Companies", total_companies)
    b.metric("Companies with indexed CVEs", with_cves)
    c.metric("Companies without indexed CVEs", without_cves)
    d.metric("P1 and P2 IP-CVE observations", p1_count + p2_count)

    st.divider()

    # Company-level priorities
    st.subheader("Company Review Priorities")

    if "company_review_priority" in company.columns:
        priority_counts = (
            company["company_review_priority"]
            .value_counts()
            .rename_axis("priority")
            .reset_index(name="companies")
        )

        st.plotly_chart(
            px.bar(
                priority_counts,
                x="priority",
                y="companies",
                title="Company Review Priority Distribution",
            ),
            use_container_width=True,
        )

    company_columns = [
        column for column in [
            "company_id",
            "current_legal_name",
            "official_domain",
            "size_category",
            "data_status",
            "company_review_priority",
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
        if column in company.columns
    ]

    show_table(company[company_columns], height=500)

    download_csv(
        company,
        "Company Risk Prioritization",
        "company_risk_prioritization.csv",
        "download_company_risk",
    )

    st.divider()

    # IP-CVE priority distribution
    st.subheader("IP-CVE Review Priorities")

    priority_counts = (
        ip_risk["ip_cve_review_priority"]
        .value_counts()
        .rename_axis("priority")
        .reset_index(name="observations")
    )

    st.plotly_chart(
        px.bar(
            priority_counts,
            x="priority",
            y="observations",
            title="IP-CVE Review Priority Distribution",
        ),
        use_container_width=True,
    )

    # Company filter
    if "company_names" in ip_risk.columns:
        names = sorted(
            ip_risk["company_names"].dropna().astype(str).unique()
        )

        selected_company = st.selectbox(
            "Filter IP-CVE observations by company",
            ["All Companies"] + names,
        )

        filtered = (
            ip_risk
            if selected_company == "All Companies"
            else ip_risk[
                ip_risk["company_names"] == selected_company
            ]
        )
    else:
        filtered = ip_risk

    risk_columns = [
        column for column in [
            "company_id",
            "company_names",
            "ip_address",
            "cve_id",
            "severity",
            "cvss_score",
            "is_kev",
            "epss_score",
            "epss_percentile",
            "evidence_status",
            "configuration_state",
            "ip_cve_review_priority",
            "priority_explanation",
        ]
        if column in filtered.columns
    ]

    st.subheader("IP-CVE Evidence Records")
    show_table(filtered[risk_columns], height=500)

    download_csv(
        filtered,
        "IP-CVE Risk Prioritization",
        "ip_cve_risk_prioritization_filtered.csv",
        "download_ip_cve_risk",
    )

    st.info(
        "P1–P5 are research review priorities, not confirmed "
        "vulnerability ratings. A configuration-match candidate "
        "requires additional asset and version verification."
    )

    # Existing research-methodology risks
    if not summary.empty:
        st.divider()
        st.subheader("Research Methodology Risk Register")
        show_table(summary)


# ==================================================
# ROUTER
# ==================================================

def render_advanced_page(page):
    if page == "Certificate Analysis":
        certificate_page()

    elif page == "KEV & EPSS Analysis":
        kev_epss_page()

    elif page == "Risk Prioritization":
        risk_page()
