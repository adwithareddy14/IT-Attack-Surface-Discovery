import pandas as pd
import requests
import time
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = ROOT / "data" / "processed" / "domain_inventory.csv"
OUTPUT_FILE = ROOT / "data" / "raw" / "ct_subdomains.csv"
ERROR_FILE = ROOT / "logs" / "ct_collection_errors.csv"
STATUS_FILE = ROOT / "data" / "raw" / "ct_collection_status.csv"

API_URL = "https://api.certspotter.com/v1/issuances"
SOURCE_NAME = "Cert Spotter"
REQUEST_DELAY = 360
TIMEOUT = 30

OUTPUT_COLUMNS = [
    "company_id",
    "company_name",
    "root_domain",
    "subdomain",
    "source",
    "observed_at_utc",
    "evidence_type",
]

ERROR_COLUMNS = [
    "company_id",
    "root_domain",
    "error",
    "observed_at_utc",
]

STATUS_COLUMNS = [
    "company_id",
    "root_domain",
    "status",
    "observed_at_utc",
    "details",
]


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def normalize_dns_name(name, root_domain):
    name = name.strip().lower().rstrip(".")

    if name.startswith("*."):
        name = name[2:]

    if not name:
        return None

    if name == root_domain or name.endswith("." + root_domain):
        return name

    return None


def save_data(rows, errors, statuses):
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    ERROR_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)

    pd.DataFrame(rows, columns=OUTPUT_COLUMNS).drop_duplicates(
        subset=["company_id", "root_domain", "subdomain"]
    ).to_csv(OUTPUT_FILE, index=False)

    pd.DataFrame(errors, columns=ERROR_COLUMNS).to_csv(
        ERROR_FILE, index=False
    )

    pd.DataFrame(statuses, columns=STATUS_COLUMNS).to_csv(
        STATUS_FILE, index=False
    )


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

    if not isinstance(records, list):
        raise ValueError("Unexpected API response format")

    discovered = set()

    for record in records:
        for raw_name in record.get("dns_names", []):
            name = normalize_dns_name(raw_name, domain)

            if name:
                discovered.add(name)

    observed_at = timestamp()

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

    if OUTPUT_FILE.exists():
        existing = pd.read_csv(OUTPUT_FILE, dtype=str).fillna("")
    else:
        existing = pd.DataFrame(columns=OUTPUT_COLUMNS)

    if ERROR_FILE.exists():
        old_errors = pd.read_csv(ERROR_FILE, dtype=str).fillna("")
    else:
        old_errors = pd.DataFrame(columns=ERROR_COLUMNS)

    if STATUS_FILE.exists():
        old_status = pd.read_csv(STATUS_FILE, dtype=str).fillna("")
    else:
        old_status = pd.DataFrame(columns=STATUS_COLUMNS)

    rows = existing.to_dict("records")
    errors = old_errors.to_dict("records")
    statuses = old_status.to_dict("records")

    completed = {
        item["company_id"]
        for item in statuses
        if item["status"] in ["success", "skipped"]
    }

    # Preserve successful results from the original collection.
    completed.update(existing["company_id"].tolist())

    # Record the known parent-domain attribution limitation.
    for _, company in companies.iterrows():
        relationship = company.get("domain_relationship", "")

        if "Parent-company domain" in relationship:
            company_id = company["company_id"]

            if company_id not in completed:
                statuses.append({
                    "company_id": company_id,
                    "root_domain": company["official_domain"],
                    "status": "skipped",
                    "observed_at_utc": timestamp(),
                    "details": "Parent-company domain; not attributed to the selected company",
                })
                completed.add(company_id)

    save_data(rows, errors, statuses)

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Passive-OSINT-Academic-Research/1.0"
    })

    pending = companies[
        ~companies["company_id"].isin(completed)
    ]

    print("Previously completed:", len(completed))
    print("Companies remaining:", len(pending))

    for index, (_, company) in enumerate(pending.iterrows(), start=1):
        company_id = company["company_id"]
        domain = company["official_domain"]

        print(f"[{index}/{len(pending)}] Collecting: {domain}")

        try:
            new_rows, record_count = collect_domain(session, company)

            rows.extend(new_rows)

            errors = [
                item for item in errors
                if item["company_id"] != company_id
            ]

            statuses.append({
                "company_id": company_id,
                "root_domain": domain,
                "status": "success",
                "observed_at_utc": timestamp(),
                "details": (
                    f"Certificate records: {record_count}; "
                    f"unique DNS names: {len(new_rows)}"
                ),
            })

            completed.add(company_id)

            print(
                f"  Certificate records: {record_count} | "
                f"Unique DNS names: {len(new_rows)}"
            )

        except requests.HTTPError as exc:
            response = exc.response
            status_code = response.status_code if response is not None else None

            error_message = str(exc)

            if status_code == 429 and response is not None:
                retry_after = response.headers.get("Retry-After")
                error_message += f" | Retry-After: {retry_after or 'not provided'}"

            errors = [
                item for item in errors
                if item["company_id"] != company_id
            ]

            errors.append({
                "company_id": company_id,
                "root_domain": domain,
                "error": error_message,
                "observed_at_utc": timestamp(),
            })

            print("  Collection failed:", error_message)

            if status_code == 429:
                print("Rate limit encountered. Stopping collection.")
                save_data(rows, errors, statuses)
                break

        except (requests.RequestException, ValueError, TypeError) as exc:
            errors = [
                item for item in errors
                if item["company_id"] != company_id
            ]

            errors.append({
                "company_id": company_id,
                "root_domain": domain,
                "error": str(exc),
                "observed_at_utc": timestamp(),
            })

            print("  Collection failed:", exc)

        save_data(rows, errors, statuses)

        if index < len(pending):
            time.sleep(REQUEST_DELAY)

    save_data(rows, errors, statuses)

    print("\nCollection checkpoint saved.")
    print("Total DNS observations:", len(rows))
    print("Successful companies:", sum(
        item["status"] == "success" for item in statuses
    ))
    print("Skipped companies:", sum(
        item["status"] == "skipped" for item in statuses
    ))
    print("Companies with errors:", len(errors))
    print("Results:", OUTPUT_FILE)
    print("Errors:", ERROR_FILE)
    print("Status:", STATUS_FILE)


if __name__ == "__main__":
    main()
