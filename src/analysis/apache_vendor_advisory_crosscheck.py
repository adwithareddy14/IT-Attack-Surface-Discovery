
import re
from html.parser import HTMLParser
from urllib.request import Request, urlopen
from pathlib import Path

import pandas as pd


INPUT_FILE = Path("data/processed/apache_component_review.csv")
OUTPUT_FILE = Path("data/processed/apache_vendor_advisory_crosscheck.csv")
APACHE_URL = "https://httpd.apache.org/security/vulnerabilities_24"


def clean_text(parts):
    return re.sub(r"\s+", " ", " ".join(parts)).strip()


class ApacheAdvisoryParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.section = ""
        self.in_h2 = False
        self.in_h3 = False
        self.h2_parts = []
        self.current = None
        self.records = []

    def finish_record(self):
        if self.current is None:
            return

        heading = clean_text(self.current["heading_parts"])
        body = clean_text(self.current["body_parts"])
        text = clean_text([heading, body])

        match = re.search(r"\bCVE-\d{4}-\d+\b", heading)

        if match:
            self.records.append({
                "cve_id": match.group(0),
                "section": self.current["section"],
                "heading": heading,
                "advisory_text": text,
            })

        self.current = None

    def handle_starttag(self, tag, attrs):

        if tag == "h2":
            self.finish_record()
            self.in_h2 = True
            self.h2_parts = []

        elif tag == "h3":
            self.finish_record()
            self.current = {
                "section": self.section,
                "heading_parts": [],
                "body_parts": [],
            }
            self.in_h3 = True

    def handle_data(self, data):

        if self.in_h2:
            self.h2_parts.append(data)

        elif self.current is not None:
            if self.in_h3:
                self.current["heading_parts"].append(data)
            else:
                self.current["body_parts"].append(data)

    def handle_endtag(self, tag):

        if tag == "h2":
            self.section = clean_text(self.h2_parts)
            self.in_h2 = False

        elif tag == "h3":
            self.in_h3 = False

    def close(self):
        super().close()
        self.finish_record()


def extract_affected_text(text):
    pattern = (
        r"(?:This issue affects|Affects)\s*"
        r"(?:\|\s*)?"
        r"(.+?)"
        r"(?=\.\s+[A-Z]|"
        r"\s+(?:Acknowledgements:|Reported to security team|"
        r"Issue public|Update\s+\d|fixed in\s+\d|"
        r"Fixed in Apache HTTP Server)\b|$)"
    )

    matches = re.findall(pattern, text, re.IGNORECASE)

    return " || ".join(
        re.sub(r"\s+", " ", item).strip(" .|")
        for item in matches
        if item.strip(" .|")
    )


if not INPUT_FILE.exists():
    raise FileNotFoundError(INPUT_FILE)


candidates = pd.read_csv(INPUT_FILE, dtype=str).fillna("")

candidate_ids = sorted(
    candidates["cve_id"].dropna().unique()
)

request = Request(
    APACHE_URL,
    headers={"User-Agent": "Mozilla/5.0"},
)

print("Downloading official Apache advisory page...")

try:
    with urlopen(request, timeout=30) as response:
        html = response.read().decode("utf-8", errors="replace")

except Exception as exc:
    raise SystemExit(
        f"Could not download Apache advisory page: {exc}"
    )


parser = ApacheAdvisoryParser()
parser.feed(html)
parser.close()

official_lookup = {
    record["cve_id"]: record
    for record in parser.records
}

results = []

for cve_id in candidate_ids:

    record = official_lookup.get(cve_id)

    if record is None:
        results.append({
            "cve_id": cve_id,
            "official_status": "NOT_FOUND_ON_APACHE_2_4_PAGE",
            "official_severity": "",
            "official_section": "",
            "official_fix_release": "",
            "official_affected_text": "",
            "official_heading": "",
            "official_advisory_text": "",
        })
        continue

    text = record["advisory_text"]

    severity_match = re.search(
        r"\((critical|important|moderate|low|n/a)\)",
        record["heading"],
        re.IGNORECASE,
    )

    severity = (
        severity_match.group(1).upper()
        if severity_match
        else "NOT_STATED"
    )

    affected_text = extract_affected_text(text)

    fix_match = re.search(
        r"Fixed in Apache HTTP Server\s+([0-9.]+)",
        record["section"],
        re.IGNORECASE,
    )

    results.append({
        "cve_id": cve_id,
        "official_status": "LISTED_ON_APACHE_2_4_PAGE",
        "official_severity": severity,
        "official_section": record["section"],
        "official_fix_release": (
            fix_match.group(1) if fix_match else ""
        ),
        "official_affected_text": affected_text,
        "official_heading": record["heading"],
        "official_advisory_text": text,
    })


columns = [
    "cve_id",
    "official_status",
    "official_severity",
    "official_section",
    "official_fix_release",
    "official_affected_text",
    "official_heading",
    "official_advisory_text",
]

output = pd.DataFrame(results, columns=columns)
output.to_csv(OUTPUT_FILE, index=False)

print("\nVENDOR CROSS-CHECK SUMMARY")
print("Candidate CVEs:", len(candidate_ids))
print(
    "Listed on Apache page:",
    (output["official_status"] == "LISTED_ON_APACHE_2_4_PAGE").sum(),
)
print(
    "Not found on Apache page:",
    (output["official_status"] == "NOT_FOUND_ON_APACHE_2_4_PAGE").sum(),
)
print(
    "Official N/A severity:",
    (output["official_severity"] == "N/A").sum(),
)

print("\nIMPORTANT CVE CHECKS:")

for cve_id in ["CVE-2016-5387", "CVE-2016-8612", "CVE-2026-56449"]:

    row = output[output["cve_id"] == cve_id]

    if not row.empty:
        print("\n", cve_id)
        print(
            row[
                [
                    "official_status",
                    "official_severity",
                    "official_affected_text",
                    "official_heading",
                ]
            ].to_string(index=False)
        )

print("\nSaved:", OUTPUT_FILE)
