
import json
import urllib.request
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT = PROJECT_ROOT / "data/processed/nvd_cve_details.csv"
RAW_OUTPUT = PROJECT_ROOT / "data/raw/cisa_kev_catalog.json"
OUTPUT = PROJECT_ROOT / "data/processed/cisa_kev_enrichment.csv"

API_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

HEADERS = {
    "User-Agent": "Passive-OSINT-Academic-Research/1.0"
}


def main():
    print("Starting CISA KEV enrichment...")

    nvd = pd.read_csv(INPUT, dtype=str).fillna("")

    cve_ids = sorted(
        set(nvd["cve_id"].str.strip())
        - {""}
    )

    print("Input CVEs:", len(cve_ids))

    request = urllib.request.Request(
        API_URL,
        headers=HEADERS
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        catalog = json.loads(response.read().decode("utf-8"))

    vulnerabilities = catalog.get("vulnerabilities", [])

    print("CISA catalog version:", catalog.get("catalogVersion"))
    print("CISA catalog entries:", len(vulnerabilities))

    RAW_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    RAW_OUTPUT.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    kev_lookup = {}

    for item in vulnerabilities:
        cve_id = item.get("cveID", "").strip()

        if cve_id:
            kev_lookup[cve_id] = item

    records = []

    for cve_id in cve_ids:
        item = kev_lookup.get(cve_id)

        records.append({
            "cve_id": cve_id,
            "is_kev": bool(item),
            "vendor_project": item.get("vendorProject", "") if item else "",
            "product": item.get("product", "") if item else "",
            "vulnerability_name": item.get("vulnerabilityName", "") if item else "",
            "date_added": item.get("dateAdded", "") if item else "",
            "short_description": item.get("shortDescription", "") if item else "",
            "required_action": item.get("requiredAction", "") if item else "",
            "due_date": item.get("dueDate", "") if item else "",
            "known_ransomware_campaign_use": (
                item.get("knownRansomwareCampaignUse", "")
                if item else ""
            ),
            "forensic_triage": item.get("forensicTriage", "") if item else "",
            "notes": item.get("notes", "") if item else "",
            "cwes": ";".join(item.get("cwes", [])) if item else "",
            "catalog_version": catalog.get("catalogVersion", ""),
            "catalog_date_released": catalog.get("dateReleased", ""),
            "source_name": "CISA Known Exploited Vulnerabilities Catalog",
            "source_url": API_URL
        })

    result = pd.DataFrame(records)

    result.to_csv(
        OUTPUT,
        index=False,
        encoding="utf-8-sig"
    )

    matched = result["is_kev"].sum()

    print("\nCISA KEV enrichment completed.")
    print("Unique CVEs checked:", len(result))
    print("KEV matches:", matched)
    print("Non-KEV matches:", len(result) - matched)
    print("Duplicate CVE IDs:", result["cve_id"].duplicated().sum())
    print("Raw catalog:", RAW_OUTPUT)
    print("Processed output:", OUTPUT)


if __name__ == "__main__":
    main()
