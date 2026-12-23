import re

from threatcortex.kev.cve import extract_cves

from .profile import GROUPS, Profile

VULNERABILITY = "Vulnerabilities and exploitation"
CATEGORIES = {
    VULNERABILITY: ("vulnerability", "vulnerabilities", "exploit", "exploits", "exploitation",
                    "exploited", "zero day", "remote code execution", "privilege escalation"),
    "Ransomware": ("ransomware", "double extortion", "ransomware as a service"),
    "Data breaches": ("data breach", "data breaches", "data leak", "data leaks", "data theft",
                      "data exfiltration", "stolen data", "records exposed"),
    "Malware": ("malware", "trojan", "spyware", "infostealer", "botnet", "rootkit", "backdoor"),
    "Phishing and social engineering": ("phishing", "spearphishing", "smishing", "vishing",
                                         "social engineering", "business email compromise"),
    "Threat actors and campaigns": ("threat actor", "threat actors", "apt group",
                                    "attack campaign", "malware campaign", "phishing campaign",
                                    "ransomware group", "nation state", "espionage campaign"),
    "AI security": ("ai security", "ai safety", "prompt injection", "model poisoning", "llm",
                    "llms", "large language model", "large language models", "generative ai",
                    "ai agent", "ai agents", "model extraction"),
    "Cloud and identity security": ("cloud security", "cloud platforms", "cloud infrastructure",
                                    "aws", "azure", "gcp", "google cloud", "kubernetes", "iam",
                                    "identity security", "active directory", "entra id", "mfa",
                                    "oauth", "sso", "credential theft", "account takeover"),
    "Network security": ("network security", "network infrastructure", "firewall", "firewalls",
                         "router", "routers", "vpn", "ddos", "network segmentation"),
    "Defensive guidance": ("defensive guidance", "mitigation", "mitigations", "patch", "patches",
                           "patching", "security update", "security updates", "hardening",
                           "detection rules", "workaround", "workarounds", "security advisory"),
}
CUES = {
    20: ("actively exploited", "active exploitation", "exploited in the wild",
         "exploitation in the wild", "confirmed breach", "ransomware attack", "data stolen"),
    10: ("proof of concept", "public exploit", "exploit available", "zero day", "phishing campaign",
         "malware campaign", "data breach", "credential theft", "ransomware", "malware", "phishing"),
}


NEGATIONS = ("no", "not", "never", "no evidence of", "no signs of", "no known",
             "no reports of", "not being", "not yet", "no evidence of a")


def _reported(term: str, fields: list[str]) -> bool:
    # Suppress explicit local negations only. Topic labels still apply.
    for field in fields:
        for match in re.finditer(rf"(?<= ){re.escape(term)}(?= )", field):
            prefix = field[:match.start()]
            if not any(prefix.endswith(f" {phrase} ") for phrase in NEGATIONS):
                return True
    return False


def analyze(title: str, description: str, profile: Profile) -> dict:
    # Padding enforces token boundaries. Never form a phrase across fields.
    fields = [" " + " ".join(re.findall(r"\w+", s.casefold())) + " " for s in (title, description)]

    def matches(terms):
        return [term for term in terms if any(f" {term} " in field for field in fields)]

    reasons = {label: hits for label, terms in CATEGORIES.items() if (hits := matches(terms))}
    if extract_cves(title, description):
        reasons.setdefault(VULNERABILITY, []).append("CVE identifier")
    if not reasons:
        reasons["Other"] = ["No category rule matched"]

    indicators = {}
    relevance = 0
    for name in GROUPS:
        group = getattr(profile, name)
        if hits := matches(group.terms):
            indicators[name] = {"terms": hits, "points": group.weight}
            relevance += group.weight

    cues = {}
    for points, terms in CUES.items():
        reported = [term for term in matches(terms) if _reported(term, fields)]
        if reported:
            cues[str(points)] = reported
    return dict(categories=list(reasons), classification_reasons=reasons,
                matched_indicators=indicators, relevance_score=relevance, reporting_cues=cues)
