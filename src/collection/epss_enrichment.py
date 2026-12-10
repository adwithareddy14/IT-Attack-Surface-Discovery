
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
import gzip
import hashlib
import io
import json

import pandas as pd


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ROOT = Path(__file__).resolve().parents[2]

INPUT = ROOT / "data/processed/nvd_cve_details.csv"
OUTPUT = ROOT / "data/processed/epss_enrichment.csv"

RAW_DIR = ROOT / "data/raw"
RAW_GZIP = RAW_DIR / "epss_scores_current.csv.gz"
RAW_CSV = RAW_DIR / "epss_scores_current.csv"
METADATA = RAW_DIR / "epss_collection_metadata.json"

API_URL = (
    "https://epss.empiricalsecurity.com/"
    "epss_scores-current.csv.gz"
)

TIMEOUT = 180


# --------------------------------------------------
# DOWNLOAD OFFICIAL DAILY FEED
# --------------------------------------------------

def download_feed():
    request = Request(
        API_URL,
        headers={
            "User-Agent": "PassiveOSINTAcademicResearch/1.0",
            "Accept": "application/gzip,text/csv,*/*",
        },
    )

    with urlopen(request, timeout=TIMEOUT) as response:
        raw_bytes = response.read()

        headers = {
            "last_modified": response.headers.get("Last-Modified", ""),
            "date": response.headers.get("Date", ""),
            "content_type": response.headers.get("Content-Type", ""),
            "content_length": response.headers.get("Content-Length", ""),
            "final_url": response.geturl(),
        }

    if not raw_bytes:
        raise RuntimeError("EPSS feed download returned an empty response.")

    if raw_bytes.startswith(b"\x1f\x8b"):
        RAW_GZIP.write_bytes(raw_bytes)
        csv_bytes = gzip.decompress(raw_bytes)
        storage_format = "gzip"
    else:
        RAW_CSV.write_bytes(raw_bytes)
        csv_bytes = raw_bytes
        storage_format = "plain_csv"

    if not csv_bytes:
        raise RuntimeError("EPSS feed decompression produced empty data.")

    return csv_bytes, raw_bytes, headers, storage_format


# --------------------------------------------------
# LOAD AND VALIDATE FEED
# --------------------------------------------------

def load_feed(csv_bytes):
    feed = pd.read_csv(
        io.BytesIO(csv_bytes),
        dtype=str,
        comment='#',
        low_memory=False,
    )

    feed.columns = [
        str(column).strip().lower()
        for column in feed.columns
    ]

    required = {"cve", "epss", "percentile"}
    missing = required - set(feed.columns)

    if missing:
        raise ValueError(
            f"Unexpected EPSS feed format. Missing columns: {missing}"
        )

    feed = feed[["cve", "epss", "percentile"]].copy()

    feed["cve"] = feed["cve"].astype(str).str.strip().str.upper()
    feed = feed[feed["cve"].str.startswith("CVE-", na=False)]

    if feed["cve"].duplicated().any():
        raise ValueError(
            "Duplicate CVE identifiers found in the EPSS feed."
        )

    feed["epss"] = pd.to_numeric(feed["epss"], errors="coerce")
    feed["percentile"] = pd.to_numeric(
        feed["percentile"],
        errors="coerce",
    )

    invalid = (
        feed["epss"].isna()
        | feed["percentile"].isna()
        | ~feed["epss"].between(0, 1)
        | ~feed["percentile"].between(0, 1)
    )

    if invalid.any():
        raise ValueError(
            f"EPSS feed contains {int(invalid.sum())} invalid score rows."
        )

    return feed


# --------------------------------------------------
# ENRICH PROJECT CVEs
# --------------------------------------------------

def main():
    print("=" * 55)
    print("FIRST EPSS ENRICHMENT")
    print("=" * 55)

    if not INPUT.exists():
        raise FileNotFoundError(f"Input not found: {INPUT}")

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    nvd = pd.read_csv(INPUT, dtype=str)

    if "cve_id" not in nvd.columns:
        raise ValueError("NVD input does not contain cve_id.")

    cve_ids = (
        nvd["cve_id"]
        .dropna()
        .astype(str)
        .str.strip()
        .str.upper()
    )

    cve_ids = sorted(set(
        cve for cve in cve_ids if cve.startswith("CVE-")
    ))

    if not cve_ids:
        raise ValueError("No valid CVE identifiers found in NVD input.")

    print("NVD input rows:", len(nvd))
    print("Unique CVEs to enrich:", len(cve_ids))

    print("\nDownloading official FIRST EPSS daily feed...")
    csv_bytes, raw_bytes, headers, storage_format = download_feed()

    feed = load_feed(csv_bytes)

    print("EPSS feed CVEs:", len(feed))
    print("Feed storage format:", storage_format)

    requested = pd.DataFrame({"cve_id": cve_ids})

    result = requested.merge(
        feed.rename(columns={
            "cve": "cve_id",
            "epss": "epss_score",
            "percentile": "epss_percentile",
        }),
        on="cve_id",
        how="left",
        validate="one_to_one",
    )

    result["epss_status"] = result["epss_score"].notna().map({
        True: "SCORED",
        False: "NO_EPSS_RECORD",
    })

    retrieved_at = datetime.now(timezone.utc).isoformat()

    result["epss_feed_last_modified"] = headers["last_modified"]
    result["epss_retrieved_at_utc"] = retrieved_at
    result["source_name"] = "FIRST Exploit Prediction Scoring System"
    result["source_url"] = API_URL

    result = result[
        [
            "cve_id",
            "epss_score",
            "epss_percentile",
            "epss_status",
            "epss_feed_last_modified",
            "epss_retrieved_at_utc",
            "source_name",
            "source_url",
        ]
    ]

    result.to_csv(
        OUTPUT,
        index=False,
        encoding="utf-8-sig",
    )

    metadata = {
        "source": "FIRST EPSS",
        "source_url": API_URL,
        "retrieved_at_utc": retrieved_at,
        "response_headers": headers,
        "storage_format": storage_format,
        "raw_feed_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "input_unique_cves": len(cve_ids),
        "feed_unique_cves": len(feed),
        "scored_cves": int((result["epss_status"] == "SCORED").sum()),
        "without_epss_record": int(
            (result["epss_status"] == "NO_EPSS_RECORD").sum()
        ),
        "output_rows": len(result),
    }

    METADATA.write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )

    print("\nEPSS enrichment completed.")
    print("CVEs requested:", len(cve_ids))
    print("EPSS scores found:", metadata["scored_cves"])
    print("No EPSS record:", metadata["without_epss_record"])
    print("Duplicate output CVEs:", result["cve_id"].duplicated().sum())

    print("\nOutput:", OUTPUT)
    print("Raw feed metadata:", METADATA)

    if storage_format == "gzip":
        print("Raw compressed feed:", RAW_GZIP)
    else:
        print("Raw CSV feed:", RAW_CSV)


if __name__ == "__main__":
    main()
