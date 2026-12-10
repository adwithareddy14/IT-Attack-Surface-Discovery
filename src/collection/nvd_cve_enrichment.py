
import json
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

import pandas as pd

INPUT = Path("data/processed/shodan_cve_inventory.csv")
RAW_DIR = Path("data/raw/nvd_batches")
OUTPUT = Path("data/processed/nvd_cve_details.csv")

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BATCH_SIZE = 100

df = pd.read_csv(INPUT, dtype=str).fillna("")
cve_ids = sorted(df["cve_id"].dropna().unique())

RAW_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

def get_cvss(cve):
    metrics = cve.get("metrics", {})

    for version in ["cvssMetricV40", "cvssMetricV31",
                    "cvssMetricV30", "cvssMetricV2"]:
        entries = metrics.get(version, [])
        if entries:
            data = entries[0].get("cvssData", {})
            return (
                data.get("version", ""),
                data.get("baseScore", ""),
                data.get("baseSeverity",
                         entries[0].get("baseSeverity", "")),
                data.get("vectorString", "")
            )

    return "", "", "", ""

def extract_record(item):
    cve = item["cve"]

    description = next(
        (x.get("value", "") for x in cve.get("descriptions", [])
         if x.get("lang") == "en"),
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
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}"
    }

all_records = []
batch_count = (len(cve_ids) + BATCH_SIZE - 1) // BATCH_SIZE

for batch_number, start in enumerate(
    range(0, len(cve_ids), BATCH_SIZE), start=1
):
    batch = cve_ids[start:start + BATCH_SIZE]

    print(f"Processing batch {batch_number}/{batch_count} "
          f"({len(batch)} CVEs)")

    params = urllib.parse.urlencode({"cveIds": ",".join(batch)})
    url = f"{API_URL}?{params}"

    for attempt in range(4):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "Passive-OSINT-Research/1.0"}
            )

            with urllib.request.urlopen(request, timeout=60) as response:
                payload = json.loads(response.read().decode("utf-8"))

            break

        except urllib.error.HTTPError as error:
            if error.code == 429 or error.code >= 500:
                if attempt == 3:
                    raise
                wait = 15 * (attempt + 1)
                print(f"HTTP {error.code}; retrying in {wait} seconds")
                time.sleep(wait)
            else:
                raise

        except Exception:
            if attempt == 3:
                raise
            time.sleep(10 * (attempt + 1))

    raw_path = RAW_DIR / f"nvd_batch_{batch_number:03d}.json"
    raw_path.write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8"
    )

    returned = payload.get("vulnerabilities", [])
    for item in returned:
        all_records.append(extract_record(item))

    print("NVD records returned:", len(returned))

    # Save progress after each batch
    pd.DataFrame(all_records).to_csv(OUTPUT, index=False)

    if batch_number < batch_count:
        time.sleep(7)

returned_ids = {record["cve_id"] for record in all_records}

status_records = []
for cve_id in cve_ids:
    status_records.append({
        "cve_id": cve_id,
        "nvd_lookup_status": (
            "found" if cve_id in returned_ids
            else "not_returned_by_nvd"
        )
    })

pd.DataFrame(status_records).to_csv(
    "data/processed/nvd_lookup_status.csv",
    index=False
)

print("\nNVD collection completed")
print("Unique CVEs requested:", len(cve_ids))
print("NVD records returned:", len(returned_ids))
print("Not returned:", len(cve_ids) - len(returned_ids))
print("Output:", OUTPUT)
print("Lookup status:", "data/processed/nvd_lookup_status.csv")
