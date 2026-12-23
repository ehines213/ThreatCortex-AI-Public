"""Keep the optional demonstration data isolated and internally consistent."""
from datetime import UTC, datetime

from demo.dashboard import FEEDS, dataset
from threatcortex.analysis.guards import Summary, validate_output


def test_demo_observations():
    data = dataset(datetime(2026, 1, 2, 12, tzinfo=UTC))
    stats = data["statistics"]
    assert stats.intelligence == sum(stats.by_priority.values()) == 10
    assert sum(s.item_count for s in data["sources"]) == stats.intelligence
    assert all(s.url.endswith(".invalid/") for s in FEEDS.values())
    assert {r.provenance[0].source_id for r in data["intelligence"]} == set(FEEDS)
    assert {v.cve_id for v in data["vulnerabilities"] if v.kev} == {k.cve_id for k in data["kev"]}
    assert all(v.cve_id.startswith("CVE-0000-") for v in data["vulnerabilities"])


def test_demo_analysis_is_labeled_and_valid():
    data = dataset(datetime(2026, 1, 2, 12, tzinfo=UTC))
    drafts = [r.ai_summary for r in data["intelligence"] if r.ai_summary]
    assert len(drafts) == 2
    for draft in drafts:
        assert draft.summary.startswith("Synthetic fixture.")
        assert draft.requires_analyst_review
        validate_output(draft.model_dump(include=set(Summary.model_fields)), {"article": {}})
