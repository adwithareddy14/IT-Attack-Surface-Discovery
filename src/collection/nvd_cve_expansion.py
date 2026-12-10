import json
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

import pandas as pd


INPUT = Path("data/processed/shodan_cve_inventory.csv")
OUTPUT = Path("data/processed/nvd_cve_details.csv")
STATUS_OUTPUT = Path("data/processed/nvd_lookup_status.csv")
RAW_DIR = Path("data/raw/nvd_expansion_batches")

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BATCH_SIZE = 100

DETAIL_COLUMNS = [
    "cve_id", "nvd_status", "description", "published",
    "last_modified", "cvss_version", "cvss_score",
    "severity", "cvss_vector", "weaknesses",
    "configurations_json", "references_json",
    "source_name", "source_url"
]


def get_cvss(cve):
    metrics = cve.get("metrics", {})

    for version in [
        "cvssMetricV40", "cvssMetricV31",
        "cvssMetricV30", "cvssMetricV2"
    ]:
        entries = metrics.get(version, [])
        if entries:
            data = entries[0].get("cvssData", {})
            return (
                data.get("version", ""),
                data.get("baseScore", ""),
                data.get(
                    "baseSeverity",
                    entries[0].get("baseSeverity", "")
                ),
                data.get("vectorString", "")
            )

    return "", "", "", ""


def extract_record(item):
    cve = item["cve"]

    description = next(
        (
            x.get("value", "")
            for x in cve.get("descriptions", [])
            if x.get("lang") == "en"
        ),
        ""
    )

    version, score, severity, vector = get_cvss(cve)

    weaknesses = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en":
                weaknesses.append(desc.get("value", ""))

    references = [
        ref.get("url", "")
        for ref in cve.get("references", [])
    ]

    return {
        "cve_id": cve.get("id", ""),
        "nvd_status": cve.get("vulnStatus", ""),
        "description": description,
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "cvss_version": version,
        "cvss_score": score,
        "severity": severity,
        "cvss_vector": vector,
        "weaknesses": ";".join(sorted(set(weaknesses))),
        "configurations_json": json.dumps(
            cve.get("configurations", []),
            ensure_ascii=False
        ),
        "references_json": json.dumps(
            references,
            ensure_ascii=False
        ),
        "source_name": "NVD CVE API 2.0",
        "source_url": (
            f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}"
        )
    }


def fetch_batch(batch):
    params = urllib.parse.urlencode({
        "cveIds": ",".join(batch)
    })
    url = f"{API_URL}?{params}"

    for attempt in range(4):
        try:
            request = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Passive-OSINT-Research/1.0"
                }
            )

            with urllib.request.urlopen(
                request, timeout=60
            ) as response:
                return json.loads(
                    response.read().decode("utf-8")
                )

        except urllib.error.HTTPError as error:
            if error.code == 429 or error.code >= 500:
                if attempt == 3:
                    raise

                wait = 15 * (attempt + 1)
                print(
                    f"HTTP {error.code}; retrying in {wait}s"
                )
                time.sleep(wait)

            else:
                raise

        except Exception:
            if attempt == 3:
                raise

            time.sleep(10 * (attempt + 1))

    raise RuntimeError("NVD batch failed")


def main():
    source = pd.read_csv(INPUT, dtype=str).fillna("")
    cve_ids = sorted(set(source["cve_id"].str.upper()) - {""})

    existing = pd.read_csv(
        OUTPUT, dtype=str
    ).fillna("") if OUTPUT.exists() else pd.DataFrame(
        columns=DETAIL_COLUMNS
    )

    statuses = pd.read_csv(
        STATUS_OUTPUT, dtype=str
    ).fillna("") if STATUS_OUTPUT.exists() else pd.DataFrame(
        columns=["cve_id", "nvd_lookup_status"]
    )

    existing = existing.drop_duplicates(
        subset=["cve_id"], keep="last"
    )

    status_map = dict(zip(
        statuses["cve_id"].str.upper(),
        statuses["nvd_lookup_status"]
    ))

    existing_ids = set(existing["cve_id"].str.upper())

    pending = [
        cve for cve in cve_ids
        if cve not in existing_ids
    ]

    print("Total unique CVEs:", len(cve_ids))
    print("Existing NVD records preserved:", len(existing_ids))
    print("New CVEs to query:", len(pending))

    if not pending:
        print("No new CVEs require lookup.")
        return

    RAW_DIR.mkdir(parents=True, exist_ok=True)

    batch_count = (
        len(pending) + BATCH_SIZE - 1
    ) // BATCH_SIZE

    records = existing.to_dict("records")

    for batch_number, start in enumerate(
        range(0, len(pending), BATCH_SIZE),
        start=1
    ):
        batch = pending[start:start + BATCH_SIZE]

        print(
            f"\nProcessing expansion batch "
            f"{batch_number}/{batch_count} "
            f"({len(batch)} CVEs)"
        )

        payload = fetch_batch(batch)

        raw_path = RAW_DIR / (
            f"nvd_expansion_batch_{batch_number:03d}.json"
        )

        raw_path.write_text(
            json.dumps(payload, indent=2),
            encoding="utf-8"
        )

        returned = payload.get("vulnerabilities", [])
        returned_ids = set()

        for item in returned:
            record = extract_record(item)
            records.append(record)
            returned_ids.add(record["cve_id"].upper())

        for cve in batch:
            status_map[cve] = (
                "found"
                if cve in returned_ids
                else "not_returned_by_nvd"
            )

        details = pd.DataFrame(
            records, columns=DETAIL_COLUMNS
        ).drop_duplicates(
            subset=["cve_id"], keep="last"
        )

        details.to_csv(OUTPUT, index=False)

        status_df = pd.DataFrame([
            {
                "cve_id": cve,
                "nvd_lookup_status": status_map.get(
                    cve, "found"
                )
            }
            for cve in cve_ids
        ])

        status_df.to_csv(STATUS_OUTPUT, index=False)

        print("NVD records returned:", len(returned))
        print("Total saved NVD records:", len(details))

        if batch_number < batch_count:
            time.sleep(7)

    print("\nNVD expansion completed.")
    print("Unique CVEs requested:", len(cve_ids))
    print("NVD records saved:", len(details))
    print(
        "Found:",
        (status_df["nvd_lookup_status"] == "found").sum()
    )
    print(
        "Not returned:",
        (
            status_df["nvd_lookup_status"]
            == "not_returned_by_nvd"
        ).sum()
    )
    print("Details:", OUTPUT)
    print("Status:", STATUS_OUTPUT)


if __name__ == "__main__":
    main()