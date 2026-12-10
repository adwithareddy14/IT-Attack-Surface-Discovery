
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "repository_audit.txt"

EXCLUDED = {
    ".git", ".venv", "venv", "__pycache__",
    ".pytest_cache", "backups"
}

INCLUDE_EXTENSIONS = {".py", ".md", ".txt", ".toml", ".ini"}
INCLUDE_FILES = {
    "README.md", ".gitignore", ".env.example",
    "requirements.txt"
}

files = []

for path in ROOT.rglob("*"):
    if not path.is_file():
        continue

    relative = path.relative_to(ROOT)

    if any(part in EXCLUDED for part in relative.parts):
        continue

    if path.name in INCLUDE_FILES or path.suffix.lower() in INCLUDE_EXTENSIONS:
        if path.name != OUTPUT.name and path.name != Path(__file__).name:
            files.append(path)

with OUTPUT.open("w", encoding="utf-8") as audit:
    audit.write("REPOSITORY SOURCE AUDIT\n")
    audit.write("=" * 80 + "\n")

    for path in sorted(files):
        relative = path.relative_to(ROOT)
        audit.write(f"\n\n{'=' * 80}\n")
        audit.write(f"FILE: {relative}\n")
        audit.write(f"{'=' * 80}\n")

        try:
            audit.write(path.read_text(encoding="utf-8"))
        except Exception as error:
            audit.write(f"\nREAD ERROR: {error}\n")

    audit.write("\n\nGIT STATUS\n")
    audit.write("=" * 80 + "\n")

    try:
        result = subprocess.run(
            ["git", "status", "--short", "--untracked-files=all"],
            cwd=ROOT,
            capture_output=True,
            text=True
        )
        audit.write(result.stdout or "No Git changes reported.\n")
    except Exception as error:
        audit.write(f"Git status error: {error}\n")

print("Audit file created:", OUTPUT)
print("Source files collected:", len(files))
print("File size:", OUTPUT.stat().st_size, "bytes")
