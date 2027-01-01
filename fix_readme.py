from pathlib import Path
import re

readme = Path("README.md")
lines = readme.read_text(encoding="utf-8").splitlines(keepends=True)

fixed_lines = []
inside_code_block = False

for line in lines:
    stripped = line.lstrip()

    if stripped.startswith("```") or stripped.startswith("~~~"):
        inside_code_block = not inside_code_block
        fixed_lines.append(line)
        continue

    if not inside_code_block:
        line = re.sub(
            r"\\+([#\[\]\(\)\-\*_`>])",
            r"\1",
            line
        )

    fixed_lines.append(line)

readme.write_text("".join(fixed_lines), encoding="utf-8")

print("README Markdown formatting corrected.")