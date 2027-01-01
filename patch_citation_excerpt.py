from pathlib import Path

path = Path("refresh_explanation_citations.py")
content = path.read_text(encoding="utf-8")

old_line = '            "excerpt": document[:700].strip()'

new_line = '            "excerpt": build_evidence_excerpt(rule_id, document)'

helper = '''

def build_evidence_excerpt(rule_id, document):
    """Keep the passage surrounding rule-specific supporting evidence."""
    text = re.sub(r"\\\\s+", " ", str(document or "")).strip()
    lower = text.lower()

    anchors = {
        "FW-001": [
            "generic (0.0.0.0/0)", "0.0.0.0/0",
            "ssh on port 22", "port 22"
        ],
        "FW-002": [
            "generic (0.0.0.0/0)", "0.0.0.0/0",
            "rdp on port 3389", "port 3389"
        ],
        "FW-003": ["default-allow-internal:"],
        "FW-004": ["default-allow-icmp:"],
        "LOG-002": [
            "service account token creator",
            "token creator roles",
            "token creator"
        ],
        "LOG-001": [
            "auditconfigs", "admin activity logs",
            "setiampolicy", "iam policy"
        ],
        "FW-005": [
            'resource.type="gce_firewall_rule"',
            "firewall rule changes"
        ],
    }

    position = -1

    for anchor in anchors.get(rule_id, []):
        position = lower.find(anchor)
        if position >= 0:
            break

    if position < 0:
        return text[:700].strip()

    start = max(0, position - 300)
    end = min(len(text), position + 600)

    return text[start:end].strip()

'''

if content.count(old_line) != 1:
    raise SystemExit(
        "Expected exactly one original excerpt line. No changes made."
    )

if "def build_evidence_excerpt(" in content:
    raise SystemExit(
        "Excerpt helper already exists. No changes made."
    )

if "RULES = {" not in content:
    raise SystemExit("Could not locate RULES section. No changes made.")

content = content.replace(
    "RULES = {",
    helper + "\\nRULES = {",
    1
)

content = content.replace(old_line, new_line, 1)

path.write_text(content, encoding="utf-8")
print("Citation excerpt logic updated successfully.")
