from pathlib import Path
import re

path = Path("README.md")
content = path.read_text(encoding="utf-8")

# Remove backslashes immediately before Markdown parentheses.
content = re.sub(
    chr(92) + r"([()])",
    lambda match: match.group(1),
    content
)

path.write_text(content, encoding="utf-8")

print("README links corrected.")
print("Remaining escaped opening parentheses:",
      content.count(chr(92) + "("))