
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import requests


BASE_URL = "https://api.ctlogs.dev/v1"
PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = PROJECT_ROOT / "data" / "processed" / "domain_inventory.csv"
OUTPUT_DIR = PROJECT_ROOT / "data" / "raw"

LIST_FILE = OUTPUT_DIR / "certificate_metadata_observations.csv"
STATUS_FILE = PROJECT_ROOT / "data" / "processed" / "certificate_collection_status.csv"
STATE_FILE = OUTPUT_DIR / "certificate_collection_state.json"

MAX_REQUESTS_PER_DAY = 90
MAX_PAGES_PER_DOMAIN = 10
REQUEST_DELAY_SECONDS = 2
REQUEST_TIMEOUT = 30

HEADERS = {
    "User-Agent": "Passive-OSINT-Academic-Research/1.0"
}

LIST_COLUMNS = [
    "company_id", "company_name", "root_domain",
    "certificate_id", "matched_domain", "matched_names",
    "not_before", "not_after", "issuer",
    "key_algo", "san_count", "serial_hex",
    "source", "collected_at_utc"
]

STATUS_COLUMNS = [
    "company_id", "company_name", "root_domain",
    "collection_status", "pages_collected",
    "certificates_collected", "details_collected",
    "error"
]


def load_csv(path, columns):
    if path.exists():
        return pd.read_csv(path).reindex(columns=columns)
    return pd.DataFrame(columns=columns)


def save_csv(df, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False, encoding="utf-8-sig")


def load_state():
    if STATE_FILE.exists():
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    else:
        state = {}

    state.setdefault("completed_domains", {})
    state.setdefault("detail_ids", [])
    state.setdefault("request_date", "")
    state.setdefault("requests_used_today", 0)

    return state


def save_state(state):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(
        json.dumps(state, indent=2),
        encoding="utf-8"
    )


def update_status(status, row):
    status = status[
        status["company_id"].astype(str) != str(row["company_id"])
    ]

    status = pd.concat(
        [status, pd.DataFrame([row])],
        ignore_index=True
    )

    return status


def api_get(session, url, params=None):
    global requests_used, state

    if state["requests_used_today"] >= MAX_REQUESTS_PER_DAY:
        raise RuntimeError("DAILY_REQUEST_LIMIT_REACHED")

    # Persist the request count before sending the request.
    state["requests_used_today"] += 1
    requests_used += 1
    save_state(state)

    response = session.get(
        url,
        params=params,
        timeout=REQUEST_TIMEOUT
    )

    if response.status_code == 429:
        raise RuntimeError("API_RATE_LIMIT_REACHED")

    response.raise_for_status()
    time.sleep(REQUEST_DELAY_SECONDS)

    return response.json()


def main():
    global requests_used, state

    requests_used = 0

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)

    inventory = pd.read_csv(INPUT_FILE)
    observations = load_csv(LIST_FILE, LIST_COLUMNS)
    status = load_csv(STATUS_FILE, STATUS_COLUMNS)

    # Load state BEFORE using the request counter.
    state = load_state()

    # Use UTC date to avoid resetting the budget too early
    # at the local midnight boundary.
    today = datetime.now(timezone.utc).date().isoformat()

    if state["request_date"] != today:
        state["request_date"] = today
        state["requests_used_today"] = 0

    save_state(state)

    session = requests.Session()
    session.headers.update(HEADERS)

    for _, company in inventory.iterrows():

        company_id = company["company_id"]
        company_name = company["current_legal_name"]
        domain = company["official_domain"]
        relationship = company.get("domain_relationship", "")

        # Do not attribute parent-company assets to a subsidiary.
        if pd.notna(relationship) and "parent" in str(relationship).lower():

            status = update_status(status, {
                "company_id": company_id,
                "company_name": company_name,
                "root_domain": domain,
                "collection_status": "SKIPPED_PARENT_DOMAIN_ATTRIBUTION",
                "pages_collected": 0,
                "certificates_collected": 0,
                "details_collected": 0,
                "error": ""
            })

            save_csv(status, STATUS_FILE)
            continue

        domain_state = state["completed_domains"].get(domain, {})

        if domain_state.get("complete", False):
            continue

        cursor = domain_state.get("next_cursor")
        pages_total = domain_state.get("pages_collected", 0)
        pages_this_run = 0
        error = ""
        result_status = "IN_PROGRESS"

        try:
            while pages_this_run < MAX_PAGES_PER_DOMAIN:

                params = {"after": cursor} if cursor else None

                data = api_get(
                    session,
                    f"{BASE_URL}/subdomains/{domain}",
                    params=params
                )

                rows = []

                for cert in data.get("rows", []):
                    rows.append({
                        "company_id": company_id,
                        "company_name": company_name,
                        "root_domain": domain,
                        "certificate_id": cert.get("id"),
                        "matched_domain": cert.get("match"),
                        "matched_names": json.dumps(
                            cert.get("matches", [])
                        ),
                        "not_before": cert.get("not_before"),
                        "not_after": cert.get("not_after"),
                        "issuer": cert.get("issuer"),
                        "key_algo": cert.get("key_algo"),
                        "san_count": cert.get("san_count"),
                        "serial_hex": cert.get("serial_hex"),
                        "source": "CTLogs.dev",
                        "collected_at_utc": datetime.now(
                            timezone.utc
                        ).isoformat()
                    })

                if rows:
                    observations = pd.concat(
                        [observations, pd.DataFrame(rows)],
                        ignore_index=True
                    )

                    observations = observations.drop_duplicates(
                        ["company_id", "certificate_id"]
                    )

                    save_csv(observations, LIST_FILE)

                pages_this_run += 1
                pages_total += 1

                cursor = data.get("next_cursor")

                state["completed_domains"][domain] = {
                    "next_cursor": cursor,
                    "pages_collected": pages_total,
                    "complete": not data.get("has_next", False)
                }

                save_state(state)

                if not data.get("has_next", False):
                    result_status = "SUCCESS"
                    break

                if not cursor:
                    result_status = "INCOMPLETE_NO_CURSOR"
                    break

            if (
                pages_this_run >= MAX_PAGES_PER_DOMAIN
                and cursor
            ):
                result_status = "PAGE_LIMIT_REACHED"

        except Exception as exc:
            error = str(exc)

            if "DAILY_REQUEST_LIMIT_REACHED" in error:
                result_status = "DAILY_REQUEST_LIMIT_REACHED"
            elif "API_RATE_LIMIT_REACHED" in error:
                result_status = "API_RATE_LIMITED"
            else:
                result_status = "ERROR"

        company_observations = observations[
            observations["company_id"].astype(str) == str(company_id)
        ]

        status = update_status(status, {
            "company_id": company_id,
            "company_name": company_name,
            "root_domain": domain,
            "collection_status": result_status,
            "pages_collected": pages_total,
            "certificates_collected": len(company_observations),
            "details_collected": 0,
            "error": error
        })

        save_csv(status, STATUS_FILE)

        if state["requests_used_today"] >= MAX_REQUESTS_PER_DAY:
            print("Daily request budget reached.")

            remaining_companies = inventory.iloc[
                inventory.index.get_loc(company.name) + 1:
            ]

            for _, pending in remaining_companies.iterrows():
                pending_id = str(pending["company_id"])

                # Preserve all previously recorded company statuses.
                if pending_id in status["company_id"].astype(str).values:
                    continue

                pending_relationship = pending.get("domain_relationship", "")

                if (
                    pd.notna(pending_relationship)
                    and "parent" in str(pending_relationship).lower()
                ):
                    pending_result = "SKIPPED_PARENT_DOMAIN_ATTRIBUTION"
                    pending_error = ""
                else:
                    pending_result = "NOT_ATTEMPTED_DAILY_REQUEST_LIMIT"
                    pending_error = (
                        "Daily request budget exhausted before collection attempt"
                    )

                status = update_status(status, {
                    "company_id": pending["company_id"],
                    "company_name": pending["current_legal_name"],
                    "root_domain": pending["official_domain"],
                    "collection_status": pending_result,
                    "pages_collected": 0,
                    "certificates_collected": 0,
                    "details_collected": 0,
                    "error": pending_error
                })

                save_csv(status, STATUS_FILE)

            break

    print("\nCertificate list collection finished.")
    print("API requests used this run:", requests_used)
    print("API requests used today:", state["requests_used_today"])
    print("Certificate observation rows:", len(observations))
    print("Companies represented:", observations["company_id"].nunique())
    print("Status file:", STATUS_FILE)
    print("List file:", LIST_FILE)


if __name__ == "__main__":
    main()
