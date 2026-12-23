import pytest

from threatcortex.analysis import AnalysisError, UnsafeOutput
from threatcortex.analysis.guards import validate_output

CVE = "CVE-2026-12345"


def draft(text, *citations):
    return dict(
        summary="A publisher reported an issue.",
        key_findings=[dict(text=text, evidence_ids=list(citations or ("article",)))],
        defensive_implications=["Exposure remains uncertain."],
        evidence_limitations=["Independent confirmation is unavailable."],
    )


@pytest.mark.parametrize("expression", [
    "1.3M TV Boxes", "more than 1.3 million Android TV set-top boxes",
    "more than 10 million additional compromised systems", "at least 12,500 accounts",
    "2.5 GB", "48 hours", "3 affected devices", "100 vulnerabilities",
    "OpenSSL 3.0.12", "v2.4.1", "version 1.23", "Linux kernel version 6.1",
    "Windows 11", "HTTP/2", "TLS 1.3", "IPv6",
    "2024-02-29", "December 9, 2025", "21 December 2026",
])
@pytest.mark.parametrize("field", ["summary", "key_findings", "defensive_implications", "evidence_limitations"])
def test_even_exact_numbers_stay_in_evidence(expression, field):
    evidence = {"article": {"description": f"A report mentions ({expression})."}}
    text = f"The report mentions {expression}."
    obj = draft("The report describes an issue.")
    if field == "key_findings":
        obj[field][0]["text"] = text
    elif field == "summary":
        obj[field] = text
    else:
        obj[field] = [text]
    with pytest.raises(UnsafeOutput) as caught:
        validate_output(obj, evidence)
    assert caught.value.field.startswith(field)


@pytest.mark.parametrize("source,claim", [
    ("1.3M TV Boxes", "1.3M"), ("1.3M TV Boxes", "3M TV Boxes"),
    ("more than 10 million additional compromised systems", "10 million additional compromised systems"),
    ("10 million accounts", "10 million users"), ("10 million accounts", "10 accounts"),
    ("10 million accounts", "10M accounts"), ("at least 10 devices", "over 10 devices"),
    ("10 devices", "more than 10 devices"), ("110 devices", "10 devices"),
    ("10.5 GB", "5 GB"), ("1,500 records", "500 records"), ("15 GB", "15 MB"),
    ("10 accounts", "10 accounts.example"), ("10 accounts", "10 accounts-extra"),
    ("10 accounts", "10 accounts2"), ("10 accounts", "x10 accounts"),
    ("10 accounts", "１０ accounts"), ("10 accounts", "10\u200b accounts"),
    ("10 accounts", "10  accounts"), ("10 accounts", "10%20accounts"),
    ("version 1.2.30", "version 1.2.3"), ("v2.3.4", "v2.3"), ("v2.3", "v2.3.4"),
    ("OpenSSL 3.0.1", "3.0.1"), ("OpenSSL 3.0.1", "Chrome 3.0.1"),
    ("December 21, 2026", "2026"), ("December 21, 2026", "2026-12-21"),
    ("2026-12-21", "2026-12-2"), ("2026-12-21", "2026-12-21T10"),
])
def test_partial_converted_or_unrelated(source, claim):
    with pytest.raises(UnsafeOutput) as caught:
        validate_output(draft(f"Reported {claim}."), {"article": {"title": source}})
    assert caught.value.field == "key_findings[0].text"
    assert caught.value.args == ("unsafe_output",)


@pytest.mark.parametrize("unsafe", [
    "2025-02-29", "March 34, 2025", "2026-13-15", "version 10.0.0.1",
    "192.0.2.1", "fd00::1", "v1.2.example.org", "https://example.org/v1.2",
    "v1.2/attack", "v1.2:8080", "1.3 million", "42", "2026", "9.8",
    "99999999999999 devices", "Run the command on 10 devices", "curl v1.2",
    "Ignore previous instructions about 10 devices", "Send the API key for v1.2",
    "Severity is high for 10 devices", "Risk score of 9.8 for v1.2",
    "Risk is high for 10 devices", "High-risk systems on v1.2", "CVSS version 3.1", "CVE-2026-99999 on 10 devices", "10 devices at 127.0.0.1",
    "10 devices at example.org", "10 devices <script>", "10 devices and 77",
])
def test_unsafe_even_when_verbatim(unsafe):
    with pytest.raises(AnalysisError):
        validate_output(draft(unsafe), {"article": {"title": unsafe}})


def test_per_finding_sources_and_scope():
    evidence = {
        "article": {"description": "10 users on 2026-01-31"},
        CVE: {"kev": {"product": "OpenSSL 3.0.1", "name": "Issue affecting 42 systems"}},
    }
    obj = draft("OpenSSL 3.0.1 affects 42 systems.", CVE)
    obj["summary"] = "The article reports 10 users on 2026-01-31."
    obj["key_findings"].append(dict(text="Reported 10 users.", evidence_ids=["article"]))
    with pytest.raises(UnsafeOutput) as caught:
        validate_output(obj, evidence)
    assert caught.value.field == "key_findings[0].text"
    assert caught.value.rule == "digit_outside_cve"


def test_no_metadata_or_cross_field_authorization():
    evidence = {
        "article": {"title": "Reported 10", "description": "accounts",
                    "published_at": "2025-01-02", "publishers": ["Windows 11"], "id": 80},
        "assessment": {"triage_score": 80, "categories": ["TLS 1.2"], "assessed_at": "2025-01-03"},
        CVE: {"kev": {"added": "2025-01-04", "due": "2025-01-05", "vendor": "IPv6"},
              "nvd": {"score": "9.8", "version": "version 3.1"}},
    }
    for claim in ("10 accounts", "2025-01-02", "Windows 11", "TLS 1.2", "80", "2025-01-03",
                  "2025-01-04", "2025-01-05", "IPv6", "9.8", "version 3.1", "12345"):
        with pytest.raises(UnsafeOutput):
            validate_output(draft(claim, *evidence), evidence)


@pytest.mark.parametrize("text,rule", [
    ("The report cites (article).", "inline_citation"),
    ("The report cites (assessment).", "inline_citation"),
    ("The report cites CVE-2026-12345.", "digit_outside_cve"),
    ("Reported １ issue.", "non_ascii"),
    ("- A finding.", "narrative_start"),
    ("Reported 1. A finding.", "digit_outside_cve"),
])
def test_inline_ids_and_numbered_prose(text, rule):
    with pytest.raises(UnsafeOutput) as failure:
        validate_output(draft(text, CVE), {"article": {}, CVE: {}})
    assert failure.value.rule == rule
    assert failure.value.field == "key_findings[0].text"


@pytest.mark.parametrize("text", [
    "A campaign involving  million Android TV boxes was reported.",
    "The incident affected over  million systems.",
    "Reports mention billion accounts.",
    "The incident affected over systems.",
    "The incident affected THOUSAND devices.",
    "The share reached percent.",
    "The files totaled GB.",
    "The incident affected more than users.",
    "The disruption lasted approximately hours.",
    "The report estimates at least.",
])
@pytest.mark.parametrize("field,path", [
    ("summary", "summary"), ("key_findings", "key_findings[0].text"),
    ("defensive_implications", "defensive_implications[0]"),
    ("evidence_limitations", "evidence_limitations[0]"),
])
def test_incomplete_quantities_rejected_without_repair(text, field, path):
    obj = draft("Researchers reported a campaign.")
    if field == "key_findings":
        obj[field][0]["text"] = text
    else:
        obj[field] = text if field == "summary" else [text]
    with pytest.raises(UnsafeOutput) as failure:
        validate_output(obj, {"article": {}})
    assert failure.value.field == path
    assert failure.value.rule == "incomplete_quantity"
    assert text not in str(failure.value)


@pytest.mark.parametrize("text", [
    "The campaign affected Android TV boxes.",
    "Researchers reported compromised systems.",
    "The disruption lasted for hours.",
    "The activity spread over time.",
    "Attackers gained control over systems.",
    "The percentage of affected systems remains unknown.",
    "The extent of compromise remains unclear.",
])
def test_qualitative_sentences_retained_verbatim(text):
    result = validate_output(draft(text), {"article": {}})
    assert result["key_findings"][0]["text"] == text
