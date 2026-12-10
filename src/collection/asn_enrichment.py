import pandas as pd
import requests
import ipaddress
import time

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = ROOT / "data" / "raw" / "dns_ip_observations.csv"
OUTPUT_FILE = ROOT / "data" / "raw" / "ip_asn_observations.csv"

BASE_URL = "https://stat.ripe.net/data"
TIMEOUT = 20
REQUEST_DELAY = 1
CHECKPOINT_INTERVAL = 10

COLUMNS = [
    "ip_address",
    "company_ids",
    "company_names",
    "subdomains",
    "record_types",
    "origin_asns",
    "network_prefixes",
    "asn_holders",
    "lookup_status",
    "holder_lookup_status",
    "source",
    "observed_at_utc",
    "error",
]

session = requests.Session()
session.headers.update({"User-Agent": "Passive-OSINT-Research/1.0"})


def get_json(endpoint, resource):
    url = f"{BASE_URL}/{endpoint}/data.json"

    for attempt in range(3):
        try:
            response = session.get(
                url,
                params={"resource": resource},
                timeout=TIMEOUT
            )

            if response.status_code == 429:
                wait = int(response.headers.get("Retry-After", 30))
                time.sleep(wait)
                continue

            response.raise_for_status()
            return response.json()["data"]

        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 ** (attempt + 1))

    raise RuntimeError("API request failed after retries")


def joined(values):
    return ";".join(
        sorted(set(str(v) for v in values if str(v)))
    )


def build_ip_inventory(dns):
    dns = dns[
        dns["record_type"].isin(["A", "AAAA"])
        & (dns["lookup_status"] == "success")
    ].copy()

    valid_rows = []

    for _, row in dns.iterrows():
        value = row["record_value"]

        try:
            address = ipaddress.ip_address(value)

            if address.is_global:
                valid_rows.append(row)

        except ValueError:
            continue

    dns = pd.DataFrame(valid_rows)

    grouped = []

    for ip, group in dns.groupby("record_value"):
        grouped.append({
            "ip_address": ip,
            "company_ids": joined(group["company_id"]),
            "company_names": joined(group["company_name"]),
            "subdomains": joined(group["subdomain"]),
            "record_types": joined(group["record_type"]),
        })

    return pd.DataFrame(grouped)


def save_results(results):
    output = pd.DataFrame(results, columns=COLUMNS)
    output = output.drop_duplicates(
        subset=["ip_address"],
        keep="last"
    )
    output.to_csv(OUTPUT_FILE, index=False)
    return output


def main():
    print("Loading expanded DNS observations...")

    dns = pd.read_csv(INPUT_FILE, dtype=str).fillna("")
    ips = build_ip_inventory(dns)

    print("Unique global IPs:", len(ips))

    if OUTPUT_FILE.exists():
        old = pd.read_csv(OUTPUT_FILE, dtype=str).fillna("")
    else:
        old = pd.DataFrame(columns=COLUMNS)

    old = old.reindex(columns=COLUMNS, fill_value="")

    old_records = {
        row["ip_address"]: row
        for row in old.to_dict("records")
        if row["ip_address"]
    }

    results = []

    completed = 0
    pending = 0

    for _, row in ips.iterrows():
        ip = row["ip_address"]

        previous = old_records.get(ip, {})

        # Refresh attribution using the complete DNS inventory.
        record = {
            **previous,
            **row.to_dict(),
        }

        if previous.get("lookup_status") == "success":
            # Preserve previously successful RIPEstat enrichment.
            record["origin_asns"] = previous.get("origin_asns", "")
            record["network_prefixes"] = previous.get(
                "network_prefixes", ""
            )
            record["asn_holders"] = previous.get("asn_holders", "")
            record["lookup_status"] = "success"
            record["holder_lookup_status"] = previous.get(
                "holder_lookup_status", ""
            )
            record["source"] = previous.get("source", "RIPEstat")
            record["observed_at_utc"] = previous.get(
                "observed_at_utc", ""
            )
            record["error"] = previous.get("error", "")

            completed += 1
            results.append(record)
            continue

        # New IPs and previously failed IPs are queried.
        record.update({
            "origin_asns": "",
            "network_prefixes": "",
            "asn_holders": "",
            "lookup_status": "",
            "holder_lookup_status": "",
            "source": "RIPEstat",
            "observed_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "error": "",
        })

        try:
            network = get_json("network-info", ip)

            asns = [
                str(asn)
                for asn in network.get("asns", [])
            ]

            record["origin_asns"] = joined(asns)
            record["network_prefixes"] = network.get(
                "prefix", ""
            )
            record["lookup_status"] = (
                "success" if asns else "no_asn"
            )

            holders = []
            holder_errors = []

            for asn in asns:
                try:
                    overview = get_json(
                        "as-overview",
                        f"AS{asn}"
                    )

                    holder = overview.get("holder", "")

                    if holder:
                        holders.append(holder)

                except Exception as error:
                    holder_errors.append(
                        f"AS{asn}: {type(error).__name__}"
                    )

                time.sleep(REQUEST_DELAY)

            record["asn_holders"] = joined(holders)
            record["holder_lookup_status"] = (
                "success"
                if not holder_errors
                else "partial_or_failed"
            )

            if holder_errors:
                record["error"] = "; ".join(holder_errors)

        except Exception as error:
            record["lookup_status"] = "failed"
            record["holder_lookup_status"] = "not_attempted"
            record["error"] = type(error).__name__

        results.append(record)
        pending += 1

        if pending % CHECKPOINT_INTERVAL == 0:
            checkpoint_records = dict(old_records)
            checkpoint_records.update({
                item["ip_address"]: item for item in results
            })
            save_results(list(checkpoint_records.values()))
            print(
                f"New/retried IPs processed: {pending}"
                f" | Preserved successful IPs: {completed}"
            )

        time.sleep(REQUEST_DELAY)

    output = save_results(results)

    print("\nASN enrichment completed.")
    print("Output:", OUTPUT_FILE)
    print("Total IP records:", len(output))
    print("Preserved successful IPs:", completed)
    print("New/retried IPs processed:", pending)

    print("\nLookup status:")
    print(output["lookup_status"].value_counts().to_string())

    print("\nASN holder status:")
    print(
        output["holder_lookup_status"]
        .value_counts()
        .to_string()
    )

    unique_asns = {
        asn
        for values in output["origin_asns"]
        for asn in values.split(";")
        if asn
    }

    print("\nUnique ASNs:", len(unique_asns))


if __name__ == "__main__":
    main()