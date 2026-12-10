
from pathlib import Path
from datetime import datetime, timezone
import argparse
import json
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)

STATUS_FILE = LOG_DIR / "pipeline_status.json"
LATEST_LOG = LOG_DIR / "pipeline_latest.log"

SUCCESS_STATES = {
    "SUCCESS",
    "SKIPPED_UP_TO_DATE",
    "SUCCESS_WITH_COVERAGE_GAPS",
}


def utc_now():
    return datetime.now(timezone.utc)


def log(message):
    line = f"[{utc_now().isoformat()}] {message}"
    print(line, flush=True)

    with LATEST_LOG.open("a", encoding="utf-8") as file:
        file.write(line + "\n")


def path_is_today(path):
    path = ROOT / path

    if not path.exists():
        return False

    modified = datetime.fromtimestamp(
        path.stat().st_mtime,
        tz=timezone.utc,
    )

    return modified.date() == utc_now().date()


def outputs_are_fresh(outputs, inputs):
    output_paths = [ROOT / p for p in outputs]
    input_paths = [ROOT / p for p in inputs]

    if not all(p.exists() for p in output_paths):
        return False

    if not all(p.exists() for p in input_paths):
        return False

    oldest_output = min(p.stat().st_mtime for p in output_paths)
    newest_input = max(p.stat().st_mtime for p in input_paths)

    return oldest_output >= newest_input


def validate_certificate_coverage():
    import pandas as pd

    status_path = ROOT / "data/processed/certificate_collection_status.csv"
    cohort_path = ROOT / "data/processed/final_cohort.csv"

    if not status_path.exists() or not cohort_path.exists():
        return "SUCCESS_WITH_COVERAGE_GAPS"

    status = pd.read_csv(status_path, dtype=str).fillna("")
    cohort = pd.read_csv(cohort_path, dtype=str).fillna("")

    expected = set(cohort["company_id"])
    collected = set(status["company_id"])

    missing = sorted(expected - collected)

    acceptable = {
        "SUCCESS",
        "SKIPPED_PARENT_DOMAIN_ATTRIBUTION",
    }

    incomplete = status[
        ~status["collection_status"].isin(acceptable)
    ]

    if missing:
        log(f"Certificate companies missing from status file: {missing}")

    if not incomplete.empty:
        log("Certificate collection has incomplete companies:")
        log(
            incomplete[
                ["company_id", "company_name", "collection_status"]
            ].to_string(index=False)
        )

    if missing or not incomplete.empty:
        return "SUCCESS_WITH_COVERAGE_GAPS"

    return "SUCCESS"


def execute_task(task, force=False):
    name = task["name"]
    script = ROOT / task["script"]

    log("=" * 60)
    log(f"TASK: {name}")

    missing = [
        item for item in task.get("required", [])
        if not (ROOT / item).exists()
    ]

    if not script.exists():
        log(f"FAILED: Script does not exist: {script}")
        return "SCRIPT_MISSING"

    if missing:
        log(f"SKIPPED: Required inputs missing: {missing}")
        return "MISSING_INPUT"

    mode = task.get("mode", "always")

    if mode == "inputs" and not force:
        if outputs_are_fresh(
            task["outputs"],
            task["required"],
        ):
            log("SKIPPED: Outputs are newer than input datasets.")
            return "SKIPPED_UP_TO_DATE"

    if mode == "daily" and not force:
        if all(path_is_today(p) for p in task["outputs"]):
            log("SKIPPED: Daily output already exists for today.")
            return "SKIPPED_UP_TO_DATE"

    log(f"STARTED: {name}")

    try:
        process = subprocess.run(
            [sys.executable, str(script)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1800,
        )

        if process.stdout:
            for line in process.stdout.splitlines():
                log(line)

        if process.stderr:
            for line in process.stderr.splitlines():
                log("STDERR: " + line)

        if process.returncode != 0:
            log(f"FAILED: {name}, exit code {process.returncode}")
            return "FAILED"

        missing_outputs = [
            item for item in task.get("outputs", [])
            if not (ROOT / item).exists()
        ]

        if missing_outputs:
            log(f"FAILED: Expected outputs missing: {missing_outputs}")
            return "OUTPUT_MISSING"

        if task.get("special") == "certificates":
            result = validate_certificate_coverage()
            log(f"Certificate collection result: {result}")
            return result

        log(f"SUCCESS: {name}")
        return "SUCCESS"

    except subprocess.TimeoutExpired:
        log(f"TIMEOUT: {name}")
        return "TIMEOUT"

    except Exception as error:
        log(f"ERROR: {name}: {error}")
        return "ERROR"


def main():
    parser = argparse.ArgumentParser(
        description="Master pipeline for the passive OSINT research project."
    )

    parser.add_argument(
        "--skip-certificates",
        action="store_true",
        help="Do not run resumable certificate collection.",
    )

    parser.add_argument(
        "--refresh-dns",
        action="store_true",
        help="Force fresh CNAME target DNS assessment.",
    )

    parser.add_argument(
        "--force",
        action="store_true",
        help="Rerun freshness-controlled processing and enrichment tasks.",
    )

    args = parser.parse_args()

    LATEST_LOG.write_text("", encoding="utf-8")

    results = {
        "started_at_utc": utc_now().isoformat(),
        "python_executable": sys.executable,
        "tasks": [],
    }

    tasks = [
        {
            "name": "DNS security analysis",
            "script": "scripts/analysis/analyze_dns_security.py",
            "required": [
                "data/raw/dns_security_observations.csv",
            ],
            "outputs": [
                "data/processed/dns_security_company_summary.csv",
            ],
            "mode": "inputs",
        },
        {
            "name": "CNAME target assessment",
            "script": "scripts/analysis/cname_target_assessment.py",
            "required": [
                "data/raw/dns_ip_observations.csv",
            ],
            "outputs": [
                "data/processed/cname_target_assessment.csv",
            ],
            "mode": "inputs",
        },
        {
            "name": "Certificate metadata collection",
            "script": "src/collection/certificate_metadata_collection.py",
            "required": [
                "data/processed/domain_inventory.csv",
            ],
            "outputs": [
                "data/raw/certificate_metadata_observations.csv",
                "data/processed/certificate_collection_status.csv",
            ],
            "mode": "always",
            "special": "certificates",
        },
        {
            "name": "CISA KEV enrichment",
            "script": "src/collection/cisa_kev_enrichment.py",
            "required": [
                "data/processed/nvd_cve_details.csv",
            ],
            "outputs": [
                "data/raw/cisa_kev_catalog.json",
                "data/processed/cisa_kev_enrichment.csv",
            ],
            "mode": "daily",
        },
        {
            "name": "FIRST EPSS enrichment",
            "script": "src/collection/epss_enrichment.py",
            "required": [
                "data/processed/nvd_cve_details.csv",
            ],
            "outputs": [
                "data/raw/epss_scores_current.csv.gz",
                "data/raw/epss_collection_metadata.json",
                "data/processed/epss_enrichment.csv",
            ],
            "mode": "daily",
        },
        {
            "name": "Risk prioritization",
            "script": "scripts/analysis/build_risk_prioritization.py",
            "required": [
                "data/processed/ip_cve_correlation.csv",
                "data/processed/cisa_kev_enrichment.csv",
                "data/processed/epss_enrichment.csv",
                "data/processed/shared_ip_inventory.csv",
                "data/processed/final_cohort.csv",
            ],
            "outputs": [
                "data/processed/ip_cve_risk_prioritization.csv",
                "data/processed/company_risk_prioritization.csv",
                "data/processed/risk_prioritization_summary.json",
            ],
            "mode": "always",
            "dependencies": [
                "CISA KEV enrichment",
                "FIRST EPSS enrichment",
            ],
        },
        {
            "name": "Research exports and company profiles",
            "script": "scripts/reports/generate_research_exports.py",
            "required": [
                "data/processed/final_cohort.csv",
                "data/processed/ip_cve_risk_prioritization.csv",
                "data/processed/cisa_kev_enrichment.csv",
                "data/processed/epss_enrichment.csv",
            ],
            "outputs": [
                "reports/exports/consolidated_research_data.json",
                "reports/exports/dataset_manifest.csv",
                "reports/company_profiles/company_profiles_index.csv",
                "reports/complete_research_exports.zip",
            ],
            "mode": "always",
            "dependencies": ["Risk prioritization"],
        },
        {
            "name": "Automated security assessment PDF",
            "script": "scripts/reports/generate_security_assessment_pdf.py",
            "required": [
                "data/processed/final_cohort.csv",
                "data/processed/ip_cve_correlation.csv",
                "data/processed/cisa_kev_enrichment.csv",
                "data/processed/epss_enrichment.csv",
                "data/processed/company_risk_prioritization.csv",
            ],
            "outputs": [
                "reports/Passive_OSINT_Attack_Surface_Assessment_Report.pdf",
                "reports/pdf_report_metrics.json",
            ],
            "mode": "always",
            "dependencies": ["Risk prioritization"],
        },
        {
            "name": "Academic DOCX report and 12-slide presentation",
            "script": "scripts/reports/generate_academic_deliverables.py",
            "required": [
                "data/processed/final_cohort.csv",
                "data/processed/ip_cve_correlation.csv",
                "data/processed/company_risk_prioritization.csv",
                "data/processed/cisa_kev_enrichment.csv",
                "data/processed/epss_enrichment.csv",
            ],
            "outputs": [
                "reports/Final_Academic_Project_Report.docx",
                "reports/Passive_OSINT_Research_Presentation_12_Slides.pptx",
                "reports/academic_deliverables_metrics.json",
            ],
            "mode": "always",
            "dependencies": ["Risk prioritization"],
        },
    ]

    log("MASTER PIPELINE STARTED")
    log(f"Project root: {ROOT}")
    log(f"Certificate collection enabled: {not args.skip_certificates}")
    log(f"DNS refresh requested: {args.refresh_dns}")

    task_status = {}
    critical_failures = []

    for task in tasks:
        name = task["name"]

        if (
            name == "Certificate metadata collection"
            and args.skip_certificates
        ):
            status = "SKIPPED_BY_USER"
            log(f"SKIPPED BY USER: {name}")

        elif (
            name == "CNAME target assessment"
            and args.refresh_dns
        ):
            status = execute_task(task, force=True)

        elif any(
            task_status.get(dependency) not in SUCCESS_STATES
            for dependency in task.get("dependencies", [])
        ):
            status = "SKIPPED_DEPENDENCY"
            log(f"SKIPPED: Dependency failure for {name}")

        else:
            status = execute_task(task, force=args.force)

        task_status[name] = status

        results["tasks"].append({
            "name": name,
            "script": task["script"],
            "status": status,
        })

        if status not in SUCCESS_STATES and status not in {
            "SKIPPED_BY_USER",
        }:
            critical_failures.append(name)

    results["finished_at_utc"] = utc_now().isoformat()
    has_coverage_gaps = any(
        item["status"] == "SUCCESS_WITH_COVERAGE_GAPS"
        for item in results["tasks"]
    )
    results["overall_status"] = (
        "COMPLETED_WITH_ERRORS"
        if critical_failures
        else "COMPLETED_WITH_COVERAGE_GAPS"
        if has_coverage_gaps
        else "COMPLETED"
    )

    STATUS_FILE.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )

    log("=" * 60)
    log("MASTER PIPELINE FINISHED")

    for item in results["tasks"]:
        log(f"{item['name']}: {item['status']}")

    log(f"Overall status: {results['overall_status']}")
    log(f"Status file: {STATUS_FILE}")
    log(f"Log file: {LATEST_LOG}")

    if critical_failures:
        log(f"Tasks requiring attention: {critical_failures}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
