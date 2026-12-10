from pathlib import Path
import shutil

path = Path("scripts/reports/generate_security_assessment_pdf.py")
source = path.read_text(encoding="utf-8")
lines = source.splitlines()

start = next(
    i for i, line in enumerate(lines)
    if line.strip() == "coverage_columns = ["
)

end = next(
    i for i in range(start, len(lines))
    if lines[i].strip() == "max_rows=35,"
)

end = next(
    i for i in range(end, len(lines))
    if lines[i].strip() == ")"
) + 1

replacement = [
    '    coverage = coverage.sort_values("company_id")',
    "",
    "    coverage_identity_columns = [",
    '        "company_id", "current_legal_name", "size_category",',
    '        "certspotter_status", "ctlogs_status",',
    '        "domain_attribution_status", "shodan_coverage_status",',
    "    ]",
    "",
    "    coverage_metric_columns = [",
    '        "company_id", "combined_unique_dns_names",',
    '        "dns_observations", "dns_successful_records",',
    '        "asn_ip_associations", "shodan_ip_associations",',
    '        "shodan_successful_responses", "shodan_no_data_responses",',
    "    ]",
    "",
    "    add_table(",
    "        coverage[[c for c in coverage_identity_columns if c in coverage.columns]],",
    "        max_rows=35,",
    "        font_size=5.8,",
    "    )",
    "",
    '    subheading("Collection Counts by Company")',
    "    add_table(",
    "        coverage[[c for c in coverage_metric_columns if c in coverage.columns]],",
    "        max_rows=35,",
    "        font_size=5.8,",
    "    )",
]

backup = path.with_name(path.stem + "_before_coverage_fix.py")
shutil.copy2(path, backup)

lines[start:end] = replacement
path.write_text("\n".join(lines) + "\n", encoding="utf-8")

print("Backup:", backup)
print("Coverage tables corrected.")