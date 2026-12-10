from pathlib import Path
import shutil

path = Path("scripts/reports/generate_security_assessment_pdf.py")
lines = path.read_text(encoding="utf-8").splitlines()

# Locate the disclaimer currently on the cover page.
i = next(
    i for i, line in enumerate(lines)
    if "This report presents research observations" in line
)

# Remove its story.append(P(...)) block and preceding spacer.
start = i - 3
end = next(
    j for j in range(i, len(lines))
    if lines[j].strip() == "))"
) + 1

backup = path.with_name(path.stem + "_before_disclaimer_fix.py")
shutil.copy2(path, backup)
del lines[start:end]

# Insert the same disclaimer into the Executive Summary.
anchor = next(
    i for i, line in enumerate(lines)
    if "The outputs provide evidence-based research triage." in line
)

insert_at = next(
    j for j in range(anchor, len(lines))
    if lines[j].strip() == ")"
) + 1

lines[insert_at:insert_at] = [
    "",
    'body("This report presents research observations and evidence-based security review priorities. It is not a penetration-test report or a certification of company security.")',
]

path.write_text("\n".join(lines) + "\n", encoding="utf-8")

print("Backup:", backup)
print("Disclaimer moved into Executive Summary.")