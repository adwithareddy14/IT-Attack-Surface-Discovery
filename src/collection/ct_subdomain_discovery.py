
import pandas as pd
import requests
import time
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = ROOT / "data" / "processed" / "domain_inventory.csv"
OUTPUT_FILE = ROOT / "data" / "raw" / "ct_subdomains.csv"
ERROR_FILE = ROOT / "logs" / "ct_collection_errors.csv"

API_URL = "https://api.certspotter.com/v1/issuances"
SOURCE_NAME = "Cert Spotter"
REQUEST_DELAY = 2
TIMEOUT = 30


def normalize_dns_name(name, root_domain):
    name = name.strip().lower().rstrip(".")

    if name.startswith("*."):
        name = name[2:]

    if not name:
        return None

    if name == root_domain or name.endswith("." + root_domain):
        return name

    return None


def collect_domain(session, company):
    domain = company["official_domain"]

    params = {
        "domain": domain,
        "include_subdomains": "true",
        "expand": "dns_names",
    }

    response = session.get(API_URL, params=params, timeout=TIMEOUT)
    response.raise_for_status()

    records = response.json()
    observed_at = datetime.now(timezone.utc).isoformat()

    discovered = set()

    for record in records:
        for raw_name in record.get("dns_names", []):
            name = normalize_dns_name(raw_name, domain)

            if name:
                discovered.add(name)

    rows = []

    for name in sorted(discovered):
        rows.append({
            "company_id": company["company_id"],
            "company_name": company["current_legal_name"],
            "root_domain": domain,
            "subdomain": name,
            "source": SOURCE_NAME,
            "observed_at_utc": observed_at,
            "evidence_type": "Certificate Transparency DNS name",
        })

    return rows, len(records)


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    companies = pd.read_csv(INPUT_FILE, dtype=str).fillna("")

    required = [
        "company_id",
        "current_legal_name",
        "official_domain",
    ]

    missing = [col for col in required if col not in companies.columns]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Passive-OSINT-Academic-Research/1.0"
    })

    all_rows = []
    errors = []

    for index, company in companies.iterrows():
        domain = company["official_domain"]

        print(f"[{index + 1}/{len(companies)}] Collecting: {domain}")

        try:
            rows, record_count = collect_domain(session, company)
            all_rows.extend(rows)

            print(
                f"  Certificate records: {record_count} | "
                f"Unique DNS names: {len(rows)}"
            )

        except requests.RequestException as exc:
            errors.append({
                "company_id": company["company_id"],
                "root_domain": domain,
                "error": str(exc),
                "observed_at_utc": datetime.now(timezone.utc).isoformat(),
            })

            print(f"  Collection failed: {exc}")

        except (ValueError, TypeError) as exc:
            errors.append({
                "company_id": company["company_id"],
                "root_domain": domain,
                "error": str(exc),
                "observed_at_utc": datetime.now(timezone.utc).isoformat(),
            })

            print(f"  Data processing failed: {exc}")

        if index < len(companies) - 1:
            time.sleep(REQUEST_DELAY)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    ERROR_FILE.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "company_id",
        "company_name",
        "root_domain",
        "subdomain",
        "source",
        "observed_at_utc",
        "evidence_type",
    ]

    pd.DataFrame(all_rows, columns=columns).to_csv(
        OUTPUT_FILE, index=False
    )

    error_columns = [
        "company_id",
        "root_domain",
        "error",
        "observed_at_utc",
    ]

    pd.DataFrame(errors, columns=error_columns).to_csv(
        ERROR_FILE, index=False
    )

    print("\nCollection completed.")
    print("Companies processed:", len(companies))
    print("Unique DNS names:", len(all_rows))
    print("Collection errors:", len(errors))
    print("Results:", OUTPUT_FILE)
    print("Errors:", ERROR_FILE)


if __name__ == "__main__":
    main()
