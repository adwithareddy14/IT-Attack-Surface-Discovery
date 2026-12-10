from pathlib import Path
from datetime import datetime
import shutil

generator = Path("scripts/reports/generate_academic_deliverables.py")
source = generator.read_text(encoding="utf-8")

old = '''        cols = [
            c for c in [
                "company_id", "company_name", "collection_status",
                "pages_collected", "certificates_collected",
                "details_collected", "error",
            ]
            if c in D["certificate_status"].columns
        ]
        if cols:
            df_table(
                doc,
                D["certificate_status"][cols],
                max_rows=40,
                font_size=6,
            )
'''

new = '''        status_report = D["cohort"][
            ["company_id", "current_legal_name", "official_domain"]
        ].rename(columns={
            "current_legal_name": "cohort_company_name",
            "official_domain": "cohort_domain",
        }).merge(
            D["certificate_status"],
            on="company_id",
            how="left",
            sort=False,
        )

        status_report["company_name"] = status_report[
            "company_name"
        ].fillna(status_report["cohort_company_name"])
        status_report["root_domain"] = status_report[
            "root_domain"
        ].fillna(status_report["cohort_domain"])
        status_report["collection_status"] = status_report[
            "collection_status"
        ].fillna("NO_STATUS_RECORD")

        cols = [
            c for c in [
                "company_id", "company_name", "root_domain",
                "collection_status", "pages_collected",
                "certificates_collected", "details_collected", "error",
            ]
            if c in status_report.columns
        ]
        df_table(doc, status_report[cols], max_rows=40, font_size=6)

        doc_para(
            doc,
            "Coverage note: Sasken Technologies Limited (A036) has no "
            "recorded certificate-collection status. The saved collector "
            "state shows that the 90-request daily budget was exhausted "
            "before Sasken was reached. NO_STATUS_RECORD therefore means "
            "the collection was not attempted in this run; it does not "
            "mean that the domain has no certificates."
        )
'''

if source.count(old) != 1:
    raise SystemExit("PATCH STOPPED: expected original section was not found exactly once.")

stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup_dir = Path("backups")
backup_dir.mkdir(exist_ok=True)

generator_backup = backup_dir / f"academic_report_generator_before_sasken_fix_{stamp}.py"
shutil.copy2(generator, generator_backup)

docx = Path("reports/Final_Academic_Project_Report.docx")
if docx.exists():
    docx_backup = backup_dir / f"Final_Academic_Project_Report_before_sasken_fix_{stamp}.docx"
    shutil.copy2(docx, docx_backup)
    print("DOCX BACKUP:", docx_backup)

generator.write_text(source.replace(old, new), encoding="utf-8")

print("PATCH APPLIED")
print("GENERATOR BACKUP:", generator_backup)