"""Standalone Streamlit fixture harness. Never import this into a production process."""
from collections import Counter
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import streamlit as st

from threatcortex.api import models as m
from threatcortex.dashboard import app, views
from threatcortex.ingestion.sources import Source

FEEDS = {
    key: Source(key, name, f"https://{key}.invalid/")
    for key, name in [
        ("beacon", "Beacon Lab Notes"),
        ("harbor", "Harbor Exercise Desk"),
        ("orbit", "Orbit Test Range"),
        ("grove", "Grove Simulation Lab"),
    ]
}

# Fictional observations. Zero-year identifiers deliberately cannot name real CVEs.
STORIES = [
    ("beacon", "Relay cache returns expired access grants", "A simulated relay accepted a stale permission after a test policy change.", "Cloud and identity security", 86),
    ("orbit", "Archive preview crosses a workspace boundary", "A preview in a mock workspace included a test document from a neighbouring tenant.", "Data breaches", 78),
    ("harbor", "Gateway renewal leaves old sessions active", "A virtual gateway retained a test session after a simulated renewal.", "Network security", 68),
    ("grove", "Review queue skips a duplicate attachment", "The exercise inbox merged two different files with matching display names.", "Malware", 55),
    ("beacon", "Policy simulator delays a group update", "The group view lagged behind a simulated directory change.", "Cloud and identity security", 42),
    ("harbor", "Mock recovery messages reach the training inbox", "Participants flagged a fictional recovery notice during a drill.", "Phishing and social engineering", 37),
    ("orbit", "Lab monitors detect a gap in event ordering", "A clock change reordered test events in a collector.", "Network security", 30),
    ("grove", "Exercise ends with a clean restore check", "The training team restored a synthetic catalogue.", "Defensive guidance", 20),
    ("beacon", "Relay audit confirms a shorter cache lifetime", "The rehearsal recorded the expected expiry interval.", "Defensive guidance", 16),
    ("harbor", "Sandbox review separates shared test groups", "Reviewers split the practice directory into distinct teams.", "Cloud and identity security", 12),
]

DRAFT = dict(
    summary="Synthetic fixture. The simulated relay accepted an expired grant after a policy change.",
    key_findings=[dict(text="The exercise recorded a stale permission at the relay.", evidence_ids=["article"])],
    defensive_implications=["Compare the relay cache lifetime with the policy refresh interval."],
    evidence_limitations=["This exercise provides no evidence about deployed systems."],
    ai_generated=True, requires_analyst_review=True, prompt_version="demo-fixture",
)


DRAFTS = {
    0: DRAFT,
    1: dict(
        summary="Synthetic fixture. An archive preview displayed content from another test workspace.",
        key_findings=[dict(text="The mock preview included a document from a different tenant.",
                           evidence_ids=["article"])],
        defensive_implications=["Review how preview results are separated between tenants."],
        evidence_limitations=["Only the sandbox preview was observed."],
        ai_generated=True, requires_analyst_review=True, prompt_version="demo-fixture",
    ),
}


def dataset(now):
    sources, reports, vulnerabilities, catalog = [], [], [], []
    for i, (key, title, description, category, score) in enumerate(STORIES):
        seen = now - timedelta(minutes=8 + i * 13)
        published = seen - timedelta(minutes=30)
        linked = []
        if i < 7:
            base = (9.6, 9.1, 8.3, 7.5, 5.8, 4.2, None)[i]
            vuln = m.Vulnerability(
                cve_id=f"CVE-0000-{i+1:04}", first_seen=seen, last_seen=seen, kev=i < 2,
                kev_date_added=seen.date() if i < 2 else None,
                nvd_status="Synthetic" if base else None, base_score=base,
                severity=("CRITICAL" if base >= 9 else "HIGH" if base >= 7 else "MEDIUM") if base else None,
                cvss_version="3.1" if base else None, nvd_retrieved_at=seen if base else None)
            linked.append(vuln)
            vulnerabilities.append(vuln)
            if vuln.kev:
                catalog.append(m.Kev(cve_id=vuln.cve_id, vendor="Synthetic Lab", product="Exercise suite",
                                     vulnerability_name=title, date_added=seen.date(),
                                     due_date=seen.date() + timedelta(days=14), ransomware_use="Unknown",
                                     catalog_version="demo", retrieved_at=seen))
        observation = m.Observation(source_id=key, source_name=FEEDS[key].name,
                                    published_at=published, retrieved_at=seen)
        reports.append(m.Report(
            id=101+i, title=title, description=description, source_names=[FEEDS[key].name],
            published_at=published, first_seen=seen, last_seen=seen, assessed_at=now,
            categories=[category], priority=("Low", "Medium", "High", "Urgent")[score // 25],
            triage_score=score, relevance_score=score-5, max_cvss=linked[0].base_score if linked else None,
            kev=linked[0].kev if linked else None, provenance=[observation], provenance_truncated=False,
            vulnerabilities=linked, vulnerabilities_truncated=False,
            ai_summary=m.Draft(**DRAFTS[i], analyzed_at=now) if i in DRAFTS else None))
    for key, feed in FEEDS.items():
        times = [r.last_seen for r in reports if r.provenance[0].source_id == key]
        sources.append(m.Source(source_id=key, source_name=feed.name, item_count=len(times),
                                last_retrieved=max(times)))
    stats = m.Statistics(intelligence=len(reports), sources=len(sources), vulnerabilities=len(vulnerabilities),
                         kev_entries=len(catalog), kev_last_sync=now, enriched=sum(
                             v.base_score is not None for v in vulnerabilities),
                         by_priority=Counter(r.priority for r in reports), unassessed=0)
    return dict(statistics=stats, intelligence=reports, sources=sources,
                vulnerabilities=vulnerabilities, kev=catalog)


def get(resource, **params):
    data = dataset(st.session_state.demo_time)
    if resource == "statistics":
        return data[resource]
    if resource == "report":
        return next(row for row in data["intelligence"] if row.id == params["id"])
    rows = data[resource]
    if resource == "intelligence":
        q = params.get("q", "").casefold()
        rows = [r for r in rows if q in (r.title + " " + r.description).casefold()
                and params.get("priority", r.priority) == r.priority
                and params.get("source", r.provenance[0].source_id) == r.provenance[0].source_id
                and params.get("category", r.categories[0]) in r.categories
                and (not params.get("cve") or any(v.cve_id == params["cve"] for v in r.vulnerabilities))
                and (not params.get("kev") or params["kev"] == {True:"true", False:"false", None:"unknown"}[r.kev])
                and params.get("published_from", "") <= r.published_at.date().isoformat()
                <= params.get("published_to", "9999-12-31")]
        rows.sort(key=lambda r: getattr(r, params.get("sort", "published_at")), reverse=True)
    if resource == "vulnerabilities" and params.get("cve"):
        rows = [v for v in rows if v.cve_id == params["cve"]]
    # Vulnerabilities are already ordered by decreasing score, retrieval and KEV dates.
    start, size = params.get("offset", 0), params.get("limit", 25)
    return m.Page(items=rows[start:start+size], limit=size, offset=start, has_more=start+size < len(rows))


if __name__ == "__main__":
    # Isolate the substitution in this dedicated Streamlit process. No API or model calls.
    st.session_state.setdefault("demo_time", datetime.now(UTC).replace(microsecond=0))
    views.client = SimpleNamespace(get=get)
    views.SOURCES = FEEDS
    st.info("**Synthetic demo** · Fictional sources, CVEs and scores. The AI draft is a hand-written fixture. No model ran.")
    app.main()
