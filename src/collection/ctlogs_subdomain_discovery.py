
import time
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import requests


ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = ROOT / "data" / "processed" / "domain_inventory.csv"
OUTPUT_FILE = ROOT / "data" / "raw" / "ctlogs_subdomains.csv"
STATUS_FILE = ROOT / "data" / "raw" / "ctlogs_collection_status.csv"
ERROR_FILE = ROOT / "logs" / "ctlogs_collection_errors.csv"

BASE_URL = "https://api.ctlogs.dev/v1/subdomains"
TIMEOUT = 45
REQUEST_DELAY = 2
MAX_RETRIES = 3

# These are the 22 companies selected for CTLogs collection.
PENDING_COMPANIES = {
    "C013", "C014", "C015", "C016", "C017", "C018",
    "C019", "C021", "C023", "C024", "C025", "C026",
    "C027", "C028", "C029", "C030", "A031",
    "A032", "A033", "A034", "A035", "A036"
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def normalize_dns_name(name, root_domain):
    name = str(name).strip().lower()

    if name.startswith("*."):
        name = name[2:]

    if name == root_domain or name.endswith("." + root_domain):
        return name

    return None


def request_page(session, url, params):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = session.get(
                url,
                params=params,
                timeout=TIMEOUT
            )

            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After", "")

                print(
                    "RATE LIMITED. Retry-After:",
                    retry_after or "not provided"
                )

                if retry_after.isdigit():
                    wait_seconds = int(retry_after)
                else:
                    wait_seconds = 60 * attempt

                if attempt < MAX_RETRIES:
                    print("Waiting", wait_seconds, "seconds")
                    time.sleep(wait_seconds)
                    continue

                return None, "rate_limited"

            response.raise_for_status()

            try:
                return response.json(), "success"
            except ValueError:
                print("Invalid JSON response")
                return None, "invalid_json"

        except requests.RequestException as error:
            print("Request error:", error)

            if attempt < MAX_RETRIES:
                wait_seconds = 10 * attempt
                print("Waiting", wait_seconds, "seconds")
                time.sleep(wait_seconds)

    return None, "error"


def collect_company(session, company):
    company_id = company["company_id"]
    company_name = company["current_legal_name"]
    root_domain = company["official_domain"].lower().strip()

    url = f"{BASE_URL}/{root_domain}"
    cursor = None

    dns_names = set()
    certificate_records = 0
    page_count = 0
    history_truncated = False
    history_window_days = None
    collection_status = "success"

    while True:
        params = {}

        if cursor:
            params["after"] = cursor

        print(
            f"\n{company_id}: {company_name} ({root_domain})"
        )

        data, result = request_page(session, url, params)

        if result != "success":
            return None, {
                "company_id": company_id,
                "root_domain": root_domain,
                "status": result,
                "details": "Collection stopped before all pages completed"
            }

        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            return None, {
                "company_id": company_id,
                "root_domain": root_domain,
                "status": "invalid_response",
                "details": "Unexpected API response structure"
            }

        page_count += 1
        rows = data["rows"]
        certificate_records += len(rows)

        history_truncated = (
            history_truncated or bool(data.get("history_truncated"))
        )

        history_window_days = data.get("history_window_days")

        for row in rows:
            for name in row.get("matches", []):
                normalized = normalize_dns_name(name, root_domain)

                if normalized:
                    dns_names.add(normalized)

        print(
            f"Page {page_count}: {len(rows)} records; "
            f"{len(dns_names)} unique DNS names"
        )

        if not data.get("has_next"):
            break

        next_cursor = data.get("next_cursor")

        if not next_cursor:
            return None, {
                "company_id": company_id,
                "root_domain": root_domain,
                "status": "pagination_error",
                "details": "has_next was true but next_cursor was empty"
            }

        if page_count >= 10:
            collection_status = "page_limit_reached"
            break

        cursor = next_cursor
        time.sleep(REQUEST_DELAY)

    observed_at = utc_now()

    observations = []

    for name in sorted(dns_names):
        observations.append({
            "company_id": company_id,
            "company_name": company_name,
            "root_domain": root_domain,
            "subdomain": name,
            "source": "ctlogs.dev",
            "observed_at_utc": observed_at,
            "evidence_type": "Certificate Transparency DNS name"
        })

    details = (
        f"Certificate records: {certificate_records}; "
        f"unique DNS names: {len(dns_names)}; "
        f"pages: {page_count}; "
        f"history window: {history_window_days} days; "
        f"history truncated: {history_truncated}"
    )

    return observations, {
        "company_id": company_id,
        "root_domain": root_domain,
        "status": (
            collection_status
            if collection_status == "page_limit_reached"
            else ("success" if dns_names else "no_data")
        ),
        "details": details
    }


def load_existing_csv(file_path, columns):
    if file_path.exists():
        return pd.read_csv(file_path, dtype=str).fillna("")

    return pd.DataFrame(columns=columns)


def save_outputs(observations, statuses, errors):
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    ERROR_FILE.parent.mkdir(parents=True, exist_ok=True)

    observation_columns = [
        "company_id",
        "company_name",
        "root_domain",
        "subdomain",
        "source",
        "observed_at_utc",
        "evidence_type"
    ]

    status_columns = [
        "company_id",
        "root_domain",
        "status",
        "observed_at_utc",
        "details"
    ]

    error_columns = [
        "company_id",
        "root_domain",
        "status",
        "details"
    ]

    # Preserve existing observations and add new ones.
    old_observations = load_existing_csv(
        OUTPUT_FILE, observation_columns
    )

    new_observations = pd.DataFrame(
        observations, columns=observation_columns
    )

    combined_observations = pd.concat(
        [old_observations, new_observations],
        ignore_index=True
    )

    combined_observations = combined_observations.drop_duplicates(
        subset=["company_id", "root_domain", "subdomain", "source"],
        keep="last"
    )

    combined_observations.to_csv(OUTPUT_FILE, index=False)

    # Preserve status history.
    old_statuses = load_existing_csv(STATUS_FILE, status_columns)
    new_statuses = pd.DataFrame(statuses, columns=status_columns)

    combined_statuses = pd.concat(
        [old_statuses, new_statuses],
        ignore_index=True
    ).drop_duplicates(keep="last")

    combined_statuses.to_csv(STATUS_FILE, index=False)

    # Preserve error history.
    old_errors = load_existing_csv(ERROR_FILE, error_columns)
    new_errors = pd.DataFrame(errors, columns=error_columns)

    combined_errors = pd.concat(
        [old_errors, new_errors],
        ignore_index=True
    ).drop_duplicates(keep="last")

    combined_errors.to_csv(ERROR_FILE, index=False)


def main(target_company_id=None):
    print("Loading domain inventory...")

    inventory = pd.read_csv(INPUT_FILE, dtype=str).fillna("")

    # Select either one requested company or all 22 companies.
    if target_company_id:
        if target_company_id not in PENDING_COMPANIES:
            raise ValueError(
                f"{target_company_id} is not in PENDING_COMPANIES"
            )

        pending = inventory[
            inventory["company_id"] == target_company_id
        ].copy()

    else:
        pending = inventory[
            inventory["company_id"].isin(PENDING_COMPANIES)
        ].copy()

    print("Companies in original pending list:", len(pending))

    if target_company_id:
        if len(pending) != 1:
            raise ValueError(
                f"Expected 1 company, found {len(pending)}"
            )
    else:
        if len(pending) != 22:
            raise ValueError(
                f"Expected 22 pending companies, found {len(pending)}"
            )

    status_columns = [
        "company_id",
        "root_domain",
        "status",
        "observed_at_utc",
        "details"
    ]

    # Load previous collection statuses.
    previous_statuses = load_existing_csv(
        STATUS_FILE, status_columns
    )

    # Identify the latest status for each company.
    if not previous_statuses.empty:
        latest_statuses = previous_statuses.drop_duplicates(
            subset=["company_id"],
            keep="last"
        )

        completed_ids = set(
            latest_statuses[
                latest_statuses["status"].isin(["success", "no_data"])
            ]["company_id"]
        )

    else:
        completed_ids = set()

    # Skip companies already collected successfully.
    pending = pending[
        ~pending["company_id"].isin(completed_ids)
    ].copy()

    print("Already completed:", len(completed_ids))
    print("Companies remaining:", len(pending))

    if pending.empty:
        print("All selected companies have completed collection.")
        return

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Passive-OSINT-Academic-Research/1.0"
    })

    all_observations = []
    statuses = []
    errors = []

    for index, (_, company) in enumerate(
        pending.iterrows(), start=1
    ):
        print(f"\nCompany {index} of {len(pending)}")

        observations, status = collect_company(
            session,
            company.to_dict()
        )

        status["observed_at_utc"] = utc_now()
        statuses.append(status)

        if observations is not None:
            all_observations.extend(observations)
        else:
            errors.append(status)

        # Save progress after every company.
        save_outputs(
            observations or [],
            [status],
            [status] if observations is None else []
        )

        print("STATUS:", status["status"])
        print("DETAILS:", status["details"])

        if status["status"] == "rate_limited":
            print("Stopping collection to respect API rate limits.")
            break

        if index < len(pending):
            time.sleep(REQUEST_DELAY)

    print("\nCOLLECTION SUMMARY")
    print("Companies processed:", len(statuses))
    print("New observation rows:", len(all_observations))

    print(
        "Successful:",
        sum(s["status"] == "success" for s in statuses)
    )

    print(
        "No data:",
        sum(s["status"] == "no_data" for s in statuses)
    )

    print("Errors:", len(errors))
    print("Output:", OUTPUT_FILE)
    print("Status:", STATUS_FILE)
    print("Errors:", ERROR_FILE)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else None
    main(target)
