import re
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / "data/raw/dns_security_observations.csv"
OUTPUT = ROOT / "data/processed/dns_security_company_summary.csv"


def decode_txt(value):
    """Remove DNS presentation quotes and join split TXT character strings."""
    value = str(value or "").strip()
    chunks = re.findall(r'"((?:\\.|[^"])*)"', value)

    if chunks:
        return "".join(
            re.sub(r'\\(["\\])', r'\1', chunk)
            for chunk in chunks
        )

    return value.strip('"')


def get_status(rows):
    if rows.empty:
        return "not_collected"

    statuses = rows["lookup_status"].tolist()

    if "success" in statuses:
        return "success"

    if "timeout" in statuses or "LifetimeTimeout" in statuses:
        return "timeout"

    if "no_nameservers" in statuses:
        return "no_nameservers"

    if "nxdomain" in statuses:
        return "nxdomain"

    if "no_answer" in statuses:
        return "no_answer"

    return statuses[0]


def main():
    raw = pd.read_csv(INPUT, dtype=str).fillna("")
    summaries = []

    for company_id, company_rows in raw.groupby("company_id", sort=False):
        first = company_rows.iloc[0]

        def category_rows(category):
            return company_rows[company_rows["category"] == category]

        skipped = (
            category_rows("DOMAIN_COLLECTION")["lookup_status"]
            .eq("SKIPPED_PARENT_DOMAIN").any()
        )

        root_txt = category_rows("ROOT_TXT")
        decoded_root_txt = [
            decode_txt(value)
            for value in root_txt.loc[
                root_txt.lookup_status == "success", "record_value"
            ]
        ]

        spf_records = [
            value for value in decoded_root_txt
            if value.lower().startswith("v=spf1")
        ]

        dmarc_rows = category_rows("DMARC")
        decoded_dmarc = [
            decode_txt(value)
            for value in dmarc_rows.loc[
                dmarc_rows.lookup_status == "success", "record_value"
            ]
        ]

        valid_dmarc = [
            value for value in decoded_dmarc
            if value.lower().startswith("v=dmarc1")
            and re.search(r"(?:^|;)\s*p\s*=", value, re.I)
        ]

        dmarc_policies = []
        for record in valid_dmarc:
            match = re.search(r"(?:^|;)\s*p\s*=\s*([^;]+)", record, re.I)
            if match:
                dmarc_policies.append(match.group(1).strip())

        dkim_rows = category_rows("DKIM")
        dkim_successes = dkim_rows[dkim_rows.lookup_status == "success"]

        valid_dkim = []
        for _, row in dkim_successes.iterrows():
            record = decode_txt(row.record_value)
            match = re.search(r"(?:^|;)\s*p\s*=\s*([^;]*)", record, re.I)

            if match and match.group(1).strip():
                valid_dkim.append(row.query_name)

        def presence_status(records, lookup_rows):
            if skipped:
                return "skipped"
            if records:
                return "present"
            status = get_status(lookup_rows)
            if status == "success":
                return "not_found"
            if status in ("no_answer", "nxdomain"):
                return "not_found"
            return status

        summaries.append({
            "company_id": company_id,
            "company_name": first.company_name,
            "domain": first.domain,
            "collection_status": (
                "SKIPPED_PARENT_DOMAIN" if skipped else "COLLECTED"
            ),

            "mx_status": (
                "skipped" if skipped else get_status(category_rows("MX"))
            ),

            "spf_status": presence_status(
                spf_records, root_txt
            ),
            "spf_record_count": len(spf_records),
            "spf_multiple_records": len(spf_records) > 1,

            "dmarc_status": presence_status(
                valid_dmarc, dmarc_rows
            ),
            "dmarc_record_count": len(valid_dmarc),
            "dmarc_policy": ";".join(dmarc_policies),

            "caa_status": (
                "skipped" if skipped else get_status(category_rows("CAA"))
            ),
            "ns_status": (
                "skipped" if skipped else get_status(category_rows("NS"))
            ),
            "soa_status": (
                "skipped" if skipped else get_status(category_rows("SOA"))
            ),

            "dkim_selectors_checked": 0 if skipped else 8,
            "dkim_lookup_successes": 0 if skipped else len(dkim_successes),
            "dkim_selectors_found": 0 if skipped else len(set(valid_dkim)),

            "observed_at_utc": company_rows.observed_at_utc.max()
        })

    summary = pd.DataFrame(summaries)
    summary.to_csv(OUTPUT, index=False)

    print("========== CORRECTED DNS SECURITY ANALYSIS ==========")
    print("Companies:", len(summary))
    print("Unique companies:", summary.company_id.nunique())
    print("\nSPF:")
    print(summary.spf_status.value_counts().to_string())
    print("\nDMARC:")
    print(summary.dmarc_status.value_counts().to_string())
    print("\nDKIM:")
    print("Valid selector keys found:", summary.dkim_selectors_found.sum())
    print("Successful selector lookups:", summary.dkim_lookup_successes.sum())
    print("\nDMARC policies:")
    print(summary.dmarc_policy.value_counts().to_string())
    print("\nOutput:", OUTPUT)


if __name__ == "__main__":
    main()