
import pandas as pd
import dns.resolver
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / "data/processed/domain_inventory.csv"
RAW_OUTPUT = ROOT / "data/raw/dns_security_observations.csv"
SUMMARY_OUTPUT = ROOT / "data/processed/dns_security_company_summary.csv"

DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google",
    "k1", "s1", "s2", "mail"
]

TIMEOUT = 2
LIFETIME = 3

def query_dns(name, record_type):
    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT
    resolver.lifetime = LIFETIME

    try:
        answers = resolver.resolve(name, record_type)
        return "success", [answer.to_text() for answer in answers]
    except dns.resolver.NoAnswer:
        return "no_answer", []
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoNameservers:
        return "no_nameservers", []
    except dns.resolver.LifetimeTimeout:
        return "timeout", []
    except Exception as error:
        return type(error).__name__, []


def collect_record(company, query_name, record_type, category):
    status, values = query_dns(query_name, record_type)

    if not values:
        values = [""]

    return [{
        "company_id": company.company_id,
        "company_name": company.current_legal_name,
        "domain": company.official_domain,
        "query_name": query_name,
        "category": category,
        "record_type": record_type,
        "record_value": value,
        "lookup_status": status,
        "observed_at_utc": datetime.now(timezone.utc).isoformat()
    } for value in values]


def main():
    inventory = pd.read_csv(INPUT, dtype=str).fillna("")
    observations = []

    print("Companies in inventory:", len(inventory))

    for company in inventory.itertuples(index=False):
        domain = company.official_domain.strip().rstrip(".")
        print(f"\nProcessing {company.company_id}: {domain}")

        if "Parent-company domain" in company.domain_relationship:
            observations.append({
                "company_id": company.company_id,
                "company_name": company.current_legal_name,
                "domain": domain,
                "query_name": domain,
                "category": "DOMAIN_COLLECTION",
                "record_type": "ALL",
                "record_value": "",
                "lookup_status": "SKIPPED_PARENT_DOMAIN",
                "observed_at_utc": datetime.now(timezone.utc).isoformat()
            })
            print("Skipped: parent-domain attribution limitation")
            continue

        tasks = [
            (domain, "MX", "MX"),
            (domain, "TXT", "ROOT_TXT"),
            (domain, "CAA", "CAA"),
            (domain, "NS", "NS"),
            (domain, "SOA", "SOA"),
            ("_dmarc." + domain, "TXT", "DMARC")
        ]

        for selector in DKIM_SELECTORS:
            tasks.append((
                selector + "._domainkey." + domain,
                "TXT",
                "DKIM"
            ))

        for query_name, record_type, category in tasks:
            results = collect_record(
                company, query_name, record_type, category
            )
            observations.extend(results)

            status = results[0]["lookup_status"]
            if status == "success":
                print(f"  {category}: found")

    raw = pd.DataFrame(observations)
    RAW_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    raw.to_csv(RAW_OUTPUT, index=False)

    summaries = []

    for company in inventory.itertuples(index=False):
        subset = raw[raw.company_id == company.company_id]

        def status_for(category):
            rows = subset[subset.category == category]
            if rows.empty:
                return "not_collected"
            return rows.iloc[0].lookup_status

        root_txt = subset[
            (subset.category == "ROOT_TXT") &
            (subset.lookup_status == "success")
        ]["record_value"].tolist()

        spf_records = [
            value for value in root_txt
            if value.lower().startswith("v=spf1")
        ]

        dmarc_rows = subset[
            (subset.category == "DMARC") &
            (subset.lookup_status == "success")
        ]

        dmarc_records = dmarc_rows.record_value.tolist()
        dmarc_policies = []

        for record in dmarc_records:
            for part in record.split(";"):
                if part.strip().lower().startswith("p="):
                    dmarc_policies.append(part.strip().split("=", 1)[1])

        dkim_rows = subset[subset.category == "DKIM"]
        dkim_found = int((dkim_rows.lookup_status == "success").sum())

        skipped = status_for("DOMAIN_COLLECTION") == "SKIPPED_PARENT_DOMAIN"

        summaries.append({
            "company_id": company.company_id,
            "company_name": company.current_legal_name,
            "domain": company.official_domain,
            "collection_status": (
                "SKIPPED_PARENT_DOMAIN" if skipped else "COLLECTED"
            ),
            "mx_status": status_for("MX"),
            "spf_status": (
                "skipped" if skipped else
                "present" if spf_records else
                "not_found" if status_for("ROOT_TXT") == "success"
                else status_for("ROOT_TXT")
            ),
            "spf_record_count": len(spf_records),
            "spf_multiple_records": len(spf_records) > 1,
            "dmarc_status": (
                "skipped" if skipped else
                "present" if dmarc_records else
                "not_found" if status_for("DMARC") in
                ["no_answer", "nxdomain"]
                else status_for("DMARC")
            ),
            "dmarc_policy": ";".join(dmarc_policies),
            "caa_status": status_for("CAA"),
            "ns_status": status_for("NS"),
            "soa_status": status_for("SOA"),
            "dkim_selectors_checked": (
                0 if skipped else len(DKIM_SELECTORS)
            ),
            "dkim_selectors_found": (
                0 if skipped else dkim_found
            ),
            "observed_at_utc": datetime.now(timezone.utc).isoformat()
        })

    summary = pd.DataFrame(summaries)
    summary.to_csv(SUMMARY_OUTPUT, index=False)

    print("\n========== COLLECTION SUMMARY ==========")
    print("Companies:", len(summary))
    print("Companies represented:", summary.company_id.nunique())
    print("Raw observations:", len(raw))
    print("\nCollection status:")
    print(summary.collection_status.value_counts().to_string())

    print("\nSPF status:")
    print(summary.spf_status.value_counts().to_string())

    print("\nDMARC status:")
    print(summary.dmarc_status.value_counts().to_string())

    print("\nDKIM selectors found:",
          summary.dkim_selectors_found.sum())

    print("\nRaw output:", RAW_OUTPUT)
    print("Summary output:", SUMMARY_OUTPUT)


if __name__ == "__main__":
    main()
