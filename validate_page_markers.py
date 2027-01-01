from pathlib import Path
import re

base = Path("knowledge_base/processed/extracted")
expected = {
    "CIS_Google_Cloud_Platform_Foundation_Benchmark_v5.0.1.txt": 399,
    "NIST_AI_100-1_AI_RMF.txt": 48,
    "NIST_AI_100-2_E2025_Adversarial_Machine_Learning.txt": 127,
    "NIST_AI_600-1_Generative_AI_Profile.txt": 64,
    "NIST_SP_800-207_Zero_Trust.txt": 59,
    "NIST_SP_800-53_Release_5.2.0_Changes.txt": 2,
    "NIST_SP_800-53_Rev5.txt": 492,
    "NIST_SP_800-61_Rev3_Incident_Response.txt": 48
}

pattern = re.compile(r"^=+ PAGE (\d+) =+$", re.MULTILINE)
passed = 0

print("KNOWLEDGE BASE PAGE VALIDATION")
print("=" * 60)

for filename, expected_pages in expected.items():
    path = base / filename

    if not path.exists():
        print("FAIL | Missing:", filename)
        continue

    content = path.read_text(encoding="utf-8")
    markers = [int(x) for x in pattern.findall(content)]
    valid = (
        len(markers) == expected_pages
        and markers == list(range(1, expected_pages + 1))
    )

    print(
        ("PASS" if valid else "FAIL"),
        "|", filename,
        "| markers:", len(markers),
        "| expected:", expected_pages
    )

    if valid:
        passed += 1

print("\nDocuments passed:", passed, "/", len(expected))
print("Total expected pages:", sum(expected.values()))
