import re

CVE_PATTERN = r"CVE-[0-9]{4}-[0-9]{4,19}"
MENTION = re.compile(rf"(?<!\w){CVE_PATTERN}(?!\w)", re.IGNORECASE)


def extract_cves(title: str, description: str) -> set[str]:
    return {match.upper() for field in (title, description) for match in MENTION.findall(field)}
