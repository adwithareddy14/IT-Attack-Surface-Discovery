from pathlib import Path

path = Path("scripts/reports/generate_security_assessment_pdf.py")
source = path.read_text(encoding="utf-8")

marker = '''# ============================================================
# 13. LIMITATIONS AND ETHICAL CONSIDERATIONS
# ============================================================

heading("14. Limitations and Ethical Considerations")'''

assert source.count(marker) == 1, "QA insertion point not found exactly once."

section = '''# ============================================================
# 14. ENGINEERING VALIDATION AND REPRODUCIBILITY
# ============================================================

heading("14. Engineering Validation and Reproducibility")

body(
    "Validation is organized around syntax integrity, automated tests, "
    "dependency consistency, project-wide compilation and source-control "
    "whitespace checks. These checks help identify implementation errors "
    "and improve repeatability; they do not independently validate the "
    "accuracy or completeness of third-party OSINT observations."
)

subheading("Validation Procedures")

validation = pd.DataFrame([
    ("Python syntax", "python -m py_compile",
     "Checks syntax of individual Python modules."),
    ("Automated tests", "python -m pytest tests -v",
     "Executes the available project test suite."),
    ("Project compilation", "python -m compileall -q dashboard src tests scripts run_complete_pipeline.py",
     "Checks Python source compilation across project components."),
    ("Dependency consistency", "python -m pip check",
     "Checks installed package dependency compatibility."),
    ("Source change hygiene", "git diff --check",
     "Checks patch whitespace errors in tracked changes."),
], columns=["Validation area", "Command", "Purpose"])

add_table(validation, max_rows=10, font_size=6.5)

subheading("Reproducibility and Evidence Handling")

body(
    "The research pipeline stores collection outputs and derived datasets "
    "in structured CSV and JSON formats. Company profiles preserve "
    "company-linked observations, while the consolidated report summarizes "
    "cohort-level findings. Collection status and source limitations must "
    "be considered when reproducing or interpreting results."
)

body(
    "Automated validation checks assess software execution and data "
    "processing integrity. They do not establish that an indexed service "
    "is currently exposed, that a CVE is exploitable, or that a company "
    "has been compromised."
)

page()


# ============================================================
# 15. LIMITATIONS AND ETHICAL CONSIDERATIONS
# ============================================================

heading("15. Limitations and Ethical Considerations")'''

source = source.replace(marker, section, 1)
source = source.replace('heading("15. Conclusion")', 'heading("16. Conclusion")', 1)
source = source.replace('print("Report sections: 15")', 'print("Report sections: 16")')

path.write_text(source, encoding="utf-8")
print("Engineering validation section inserted; report now has 16 sections.")
