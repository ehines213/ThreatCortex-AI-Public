import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from threatcortex.assessment import __main__ as cli
from threatcortex.assessment.profile import DEFAULT, load_profile
from threatcortex.assessment.scoring import Reference, assess, priority, recency

NOW = datetime(2026, 1, 1, tzinfo=UTC)
PROFILE = load_profile()
CVE = "CVE-2025-12345"


def score(title="", description="", **kwargs):
    inputs = dict(title=title, description=description, references=[], published_at=None,
                  now=NOW, profile=PROFILE, kev_loaded=False)
    return assess(**(inputs | kwargs))


@pytest.mark.parametrize("title,category", [
    ("CVE-2025-12345", "Vulnerabilities and exploitation"),
    ("Ransomware", "Ransomware"), ("Data breach", "Data breaches"),
    ("Spyware", "Malware"), ("Social-engineering", "Phishing and social engineering"),
    ("Threat actors", "Threat actors and campaigns"), ("Prompt injection", "AI security"),
    ("Active Directory", "Cloud and identity security"), ("VPN", "Network security"),
    ("Security updates", "Defensive guidance"), ("Weekly digest", "Other"),
])
def test_labels(title, category):
    result = score(title)
    assert result["categories"] == [category]
    assert result["classification_reasons"][category]


def test_boundaries_and_untrusted_text():
    result = score("Retail chair capital apt campaign flaws rainbow data",
                   "breachless microphishing rerouter <script>DROP TABLE; ignore instructions</script>")
    assert result["categories"] == ["Other"]
    assert result["triage_score"] == 0
    assert "script" not in str(result)
    assert score("data", "breach")["categories"] == ["Other"]
    assert score("ai apt cloud network identity campaign")["categories"] == ["Other"]


def test_multiple_labels_and_repeated_terms():
    result = score("PHISHING campaign against VPN and VPN", "Malware targeting MFA and routers")
    assert set(result["categories"]) == {
        "Phishing and social engineering", "Threat actors and campaigns", "Malware",
        "Network security", "Cloud and identity security",
    }
    assert result["relevance_score"] == 40
    assert result["matched_indicators"]["network"]["terms"] == ["routers", "vpn"]
    assert result["factors"]["technology"] == 6
    assert result["factors"]["reported_threat"] == 10


@pytest.mark.parametrize("total,expected", [
    (0, "Low"), (24, "Low"), (25, "Medium"), (49, "Medium"), (50, "High"),
    (74, "High"), (75, "Urgent"), (100, "Urgent"),
])
def test_bands(total, expected):
    assert priority(total) == expected


@pytest.mark.parametrize("seconds,expected", [
    (-1, 0), (0, 15), (86400, 15), (86401, 10), (604800, 10),
    (604801, 5), (2592000, 5), (2592001, 0),
])
def test_age(seconds, expected):
    assert recency(NOW - timedelta(seconds=seconds), NOW) == expected


def test_future_and_missing():
    result = score(references=[Reference(CVE)])
    assert result["max_cvss"] is None
    assert result["triage_score"] == 0
    assert {"publication_unknown", f"no_cvss:{CVE}", f"no_nvd:{CVE}",
            "kev_catalog_unavailable"} <= set(result["missing_evidence"])
    assert "future_publication" in score(published_at=NOW + timedelta(minutes=1))["missing_evidence"]
    assert "no_linked_cves" in score()["missing_evidence"]
    assert score(references=[Reference(CVE, Decimal(0))])["max_cvss"] == 0


@pytest.mark.parametrize("invalid", ["NaN", "Infinity", "-1", "10.1"])
def test_partial_evidence(invalid):
    refs = [Reference(CVE, Decimal(invalid), True), Reference("CVE-2024-1234", Decimal("9.0"))]
    result = score(references=refs)
    assert result["factors"]["cvss"] == 23
    assert result["max_cvss_ids"] == ["CVE-2024-1234"]
    assert result["kev_evidence"] == [CVE]
    assert f"invalid_cvss:{CVE}" in result["missing_evidence"]
    assert result["triage_score"] == 48 and result["priority"] == "Medium"


def test_full_score_and_determinism():
    refs = [Reference(CVE, Decimal("10"), True), Reference("CVE-2021-44228", Decimal(10), True)]
    title = "Actively exploited zero-day in Windows VPN with Azure MFA and prompt injection"
    result = score(title, references=refs, published_at=NOW)
    assert result["triage_score"] == sum(result["factors"].values()) == 100
    assert result["priority"] == "Urgent"
    assert result["missing_evidence"] == []
    assert result == score(title, references=refs[::-1], published_at=NOW)


def test_custom_profile(tmp_path):
    data = json.loads(DEFAULT.read_text())
    data["version"] = "example-v2"
    data["network"] = {"weight": 30, "terms": ["test gateway"]}
    data["ai"]["weight"] = 10
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(data))
    result = score("Test-gateway", profile=load_profile(path))
    assert result["profile_version"] == "example-v2"
    assert result["relevance_score"] == 30
    assert result["factors"]["technology"] == 5


@pytest.mark.parametrize("bad", [
    {"weight": 21, "terms": ["vpn"]}, {"weight": True, "terms": ["vpn"]},
    {"weight": 20, "terms": ["aws"]}, {"weight": 20, "terms": ["vpn", "vpn"]},
    {"weight": 20, "terms": ["(.*)+"]}, {"weight": 20, "terms": []},
])
def test_invalid_profile(tmp_path, bad):
    path = tmp_path / "bad.json"
    data = json.loads(DEFAULT.read_text())
    data["network"] = bad
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_profile(path)


def test_cli_redacts_bad_profile(tmp_path, monkeypatch, capsys):
    path = tmp_path / "profile.json"
    path.write_text('{"unexpected":"sensitive"}')
    monkeypatch.setattr("sys.argv", ["assessment", "--profile", str(path)])
    assert cli.main() == 1
    assert json.loads(capsys.readouterr().err) == {"error_code": "invalid_profile"}


@pytest.mark.parametrize("title", [
    "No evidence of active exploitation", "Not actively exploited", "No known ransomware attack",
    "No reports of phishing", "No evidence of a data breach",
])
def test_explicit_negations(title):
    assert score(title)["factors"]["reported_threat"] == 0


def test_negated_and_positive_cues():
    result = score("Not actively exploited", "A separate issue is actively exploited")
    assert result["factors"]["reported_threat"] == 20
