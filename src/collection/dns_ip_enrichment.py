
import pandas as pd
import dns.resolver
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]

CERTSPOTTER_FILE = ROOT / "data" / "raw" / "ct_subdomains.csv"
CTLOGS_FILE = ROOT / "data" / "raw" / "ctlogs_subdomains.csv"
OUTPUT_FILE = ROOT / "data" / "raw" / "dns_ip_observations.csv"

RECORD_TYPES = ["A", "AAAA", "CNAME"]

OUTPUT_COLUMNS = [
    "company_id",
    "company_name",
    "root_domain",
    "subdomain",
    "record_type",
    "record_value",
    "lookup_status",
    "observed_at_utc",
]


def load_combined_subdomains():
    certspotter = pd.read_csv(CERTSPOTTER_FILE, dtype=str).fillna("")
    ctlogs = pd.read_csv(CTLOGS_FILE, dtype=str).fillna("")

    combined = pd.concat(
        [certspotter, ctlogs],
        ignore_index=True
    )

    combined = combined[
        ["company_id", "company_name", "root_domain", "subdomain"]
    ]

    combined = combined[
        (combined["company_id"] != "") &
        (combined["subdomain"] != "")
    ]

    combined = combined.drop_duplicates(
        subset=["company_id", "subdomain"],
        keep="first"
    )

    return combined.reset_index(drop=True)


def load_existing_results():
    if not OUTPUT_FILE.exists():
        return pd.DataFrame(columns=OUTPUT_COLUMNS)

    existing = pd.read_csv(
        OUTPUT_FILE,
        dtype=str
    ).fillna("")

    missing_columns = [
        col for col in OUTPUT_COLUMNS
        if col not in existing.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Existing DNS file has missing columns: {missing_columns}"
        )

    return existing[OUTPUT_COLUMNS].copy()


def resolve_record(row, record_type):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 3

    timestamp = datetime.now(timezone.utc).isoformat()

    try:
        answers = resolver.resolve(
            row["subdomain"],
            record_type
        )

        records = []

        for answer in answers:
            records.append({
                "company_id": row["company_id"],
                "company_name": row["company_name"],
                "root_domain": row["root_domain"],
                "subdomain": row["subdomain"],
                "record_type": record_type,
                "record_value": answer.to_text(),
                "lookup_status": "success",
                "observed_at_utc": timestamp,
            })

        return records

    except dns.resolver.NoAnswer:
        status = "no_answer"

    except dns.resolver.NXDOMAIN:
        status = "nxdomain"

    except dns.resolver.NoNameservers:
        status = "no_nameservers"

    except dns.resolver.LifetimeTimeout:
        status = "timeout"

    except Exception as error:
        status = type(error).__name__

    return [{
        "company_id": row["company_id"],
        "company_name": row["company_name"],
        "root_domain": row["root_domain"],
        "subdomain": row["subdomain"],
        "record_type": record_type,
        "record_value": "",
        "lookup_status": status,
        "observed_at_utc": timestamp,
    }]


def main():
    print("Loading Cert Spotter and CTLogs observations...")

    subdomains = load_combined_subdomains()
    existing = load_existing_results()

    print("Combined unique company-subdomain pairs:", len(subdomains))
    print("Existing DNS observations:", len(existing))

    completed = set(
        zip(
            existing["company_id"],
            existing["subdomain"],
            existing["record_type"]
        )
    )

    pending = []

    for _, row in subdomains.iterrows():
        for record_type in RECORD_TYPES:
            key = (
                row["company_id"],
                row["subdomain"],
                record_type
            )

            if key not in completed:
                pending.append((row, record_type))

    print("Pending DNS lookups:", len(pending))
    print("Already completed lookups:", len(completed))

    if not pending:
        print("No new DNS lookups required.")
        return

    new_results = []

    for index, (row, record_type) in enumerate(pending, start=1):
        records = resolve_record(row, record_type)
        new_results.extend(records)

        if index % 25 == 0:
            print(
                f"Processed {index}/{len(pending)} "
                f"pending lookups"
            )

        if index % 100 == 0:
            current = pd.DataFrame(
                new_results,
                columns=OUTPUT_COLUMNS
            )

            combined_output = pd.concat(
                [existing, current],
                ignore_index=True
            )

            combined_output = combined_output.drop_duplicates()


            combined_output.to_csv(
                OUTPUT_FILE,
                index=False
            )

            print("Checkpoint saved:", len(combined_output))

    new_data = pd.DataFrame(
        new_results,
        columns=OUTPUT_COLUMNS
    )

    final_output = pd.concat(
        [existing, new_data],
        ignore_index=True
    )

    final_output = final_output.drop_duplicates()

    final_output.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\nDNS enrichment completed.")
    print("Combined subdomains:", len(subdomains))
    print("New DNS lookups:", len(pending))
    print("New observations:", len(new_data))
    print("Final DNS observations:", len(final_output))
    print("Final unique company-subdomain pairs:",
          final_output[["company_id", "subdomain"]].drop_duplicates().shape[0])
    print("Final companies:", final_output["company_id"].nunique())
    print("Output:", OUTPUT_FILE)

    print("\nLookup status:")
    print(final_output["lookup_status"].value_counts().to_string())


if __name__ == "__main__":
    main()
