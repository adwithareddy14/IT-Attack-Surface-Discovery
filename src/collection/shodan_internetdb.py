
import csv
import time
from datetime import datetime, timezone
from pathlib import Path

import truststore
truststore.inject_into_ssl()

import requests


BASE_DIR = Path(__file__).resolve().parents[2]

INPUT_FILE = BASE_DIR / "data" / "raw" / "ip_asn_observations.csv"
OUTPUT_FILE = BASE_DIR / "data" / "raw" / "shodan_internetdb_observations.csv"

CHECKPOINT_INTERVAL = 10
MAX_RETRIES = 4
REQUEST_TIMEOUT = 20
REQUEST_DELAY = 1.0

SOURCE_NAME = "Shodan InternetDB"
BASE_URL = "https://internetdb.shodan.io"

FIELDNAMES = [
    "ip_address",
    "company_ids",
    "company_names",
    "subdomains",
    "asn",
    "asn_holder",
    "lookup_status",
    "http_status",
    "ports",
    "cpes",
    "hostnames",
    "tags",
    "cves",
    "source_name",
    "source_url",
    "observed_at_utc",
    "error_details",
]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def clean_list(value):
    if isinstance(value, list):
        return ";".join(str(item) for item in value)
    return ""


def load_input():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    with INPUT_FILE.open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        rows = list(csv.DictReader(file))

    if not rows:
        raise ValueError("ASN input file is empty.")

    records = {}

    for row in rows:
        ip = row["ip_address"].strip()

        if not ip:
            continue

        if ip in records:
            raise ValueError(f"Duplicate ASN input IP: {ip}")

        records[ip] = row

    return records


def load_existing():
    if not OUTPUT_FILE.exists():
        return {}

    with OUTPUT_FILE.open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        rows = list(csv.DictReader(file))

    records = {}

    for row in rows:
        ip = row.get("ip_address", "").strip()

        if not ip:
            continue

        if ip in records:
            raise ValueError(f"Duplicate existing Shodan IP: {ip}")

        records[ip] = row

    return records


def save_results(records):
    temp_file = OUTPUT_FILE.with_suffix(".tmp")

    with temp_file.open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=FIELDNAMES)
        writer.writeheader()

        for ip in sorted(records):
            row = records[ip]
            writer.writerow({
                field: row.get(field, "")
                for field in FIELDNAMES
            })

    temp_file.replace(OUTPUT_FILE)


def lookup_ip(session, ip):
    url = f"{BASE_URL}/{ip}"

    for attempt in range(1, MAX_RETRIES + 1):
        observed_at = utc_now()

        try:
            response = session.get(
                url,
                timeout=REQUEST_TIMEOUT
            )

            if response.status_code == 200:
                try:
                    data = response.json()
                except ValueError:
                    return {
                        "lookup_status": "invalid_json",
                        "http_status": 200,
                        "error_details": "Invalid JSON response",
                    }

                return {
                    "lookup_status": "success",
                    "http_status": 200,
                    "ports": clean_list(data.get("ports")),
                    "cpes": clean_list(data.get("cpes")),
                    "hostnames": clean_list(data.get("hostnames")),
                    "tags": clean_list(data.get("tags")),
                    "cves": clean_list(data.get("vulns")),
                    "error_details": "",
                    "source_url": url,
                    "observed_at_utc": observed_at,
                }

            if response.status_code == 404:
                return {
                    "lookup_status": "no_data",
                    "http_status": 404,
                    "ports": "",
                    "cpes": "",
                    "hostnames": "",
                    "tags": "",
                    "cves": "",
                    "error_details": "",
                    "source_url": url,
                    "observed_at_utc": observed_at,
                }

            if (
                response.status_code == 429
                or response.status_code >= 500
            ):
                if attempt < MAX_RETRIES:
                    wait = min(2 ** attempt, 30)
                    print(
                        f"HTTP {response.status_code} for {ip}. "
                        f"Retry {attempt}/{MAX_RETRIES}; "
                        f"waiting {wait}s."
                    )
                    time.sleep(wait)
                    continue

            return {
                "lookup_status": "http_error",
                "http_status": response.status_code,
                "error_details": response.text[:300],
                "source_url": url,
                "observed_at_utc": observed_at,
            }

        except requests.RequestException as error:
            if attempt < MAX_RETRIES:
                wait = min(2 ** attempt, 30)
                print(
                    f"Request error for {ip}. "
                    f"Retry {attempt}/{MAX_RETRIES}; "
                    f"waiting {wait}s."
                )
                time.sleep(wait)
                continue

            return {
                "lookup_status": "request_error",
                "http_status": "",
                "error_details": str(error)[:300],
                "source_url": url,
                "observed_at_utc": observed_at,
            }

    raise RuntimeError(f"Retry termination for {ip}")


def main():
    print("=" * 60)
    print("EXPANDED SHODAN INTERNETDB COLLECTION")
    print("=" * 60)

    input_records = load_input()
    existing_records = load_existing()

    unexpected = set(existing_records) - set(input_records)

    if unexpected:
        raise ValueError(
            "Existing Shodan IPs absent from ASN input: "
            + str(sorted(unexpected)[:10])
        )

    results = {}

    preserved = 0
    pending = []

    for ip, source in input_records.items():
        previous = existing_records.get(ip, {})

        # Refresh company and ASN attribution for every IP.
        record = {
            **previous,
            "ip_address": ip,
            "company_ids": source["company_ids"],
            "company_names": source["company_names"],
            "subdomains": source["subdomains"],
            "asn": source["origin_asns"],
            "asn_holder": source["asn_holders"],
            "source_name": SOURCE_NAME,
        }

        status = previous.get("lookup_status", "")

        # Preserve valid existing observations.
        if status in ("success", "no_data"):
            results[ip] = record
            preserved += 1
        else:
            pending.append((ip, source, record))

    print("Unique ASN input IPs:", len(input_records))
    print("Existing valid observations preserved:", preserved)
    print("New/failed IPs to query:", len(pending))

    if not pending:
        save_results(results)
        print("All IPs already have valid observations.")
        return

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Academic-Passive-OSINT-Research/1.0"
    })

    processed = 0

    try:
        for ip, source, record in pending:
            result = lookup_ip(session, ip)

            record.update(result)

            results[ip] = record
            processed += 1

            print(
                f"Processed {processed}/{len(pending)} "
                f"| IP: {ip} "
                f"| Status: {result['lookup_status']}"
            )

            if processed % CHECKPOINT_INTERVAL == 0:
                save_results(results)
                print(
                    "Checkpoint saved. Total records:",
                    len(results)
                )

            time.sleep(REQUEST_DELAY)

    finally:
        session.close()
        save_results(results)

    print("\nShodan collection completed.")
    print("Total IP records:", len(results))
    print("Preserved valid observations:", preserved)
    print("New/retried IPs processed:", processed)
    print("Output:", OUTPUT_FILE)

    counts = {}

    for row in results.values():
        status = row.get("lookup_status", "")
        counts[status] = counts.get(status, 0) + 1

    print("\nLookup status:")
    for status, count in sorted(counts.items()):
        print(f"{status}: {count}")

    print(
        "\nUnique companies:",
        len({
            company
            for row in results.values()
            for company in row.get("company_ids", "").split(";")
            if company
        })
    )


if __name__ == "__main__":
    main()
