"""Only fixed UI copy, enums and formatted numeric values enter rich text widgets."""
import re
import unicodedata
from datetime import UTC, date, datetime
from typing import get_args

import streamlit as st
from pydantic import ValidationError

from threatcortex.analysis import AnalysisError
from threatcortex.analysis.guards import Summary, validate_output
from threatcortex.api.models import Filters, Priority
from threatcortex.ingestion.sources import SOURCES
from threatcortex.kev.cve import CVE_PATTERN

from . import client

COLORS = {"Urgent": "red", "High": "orange", "Medium": "yellow", "Low": "blue", "Unassessed": "gray"}
PALETTE = ["#FF647E", "#FF9957", "#F5D56B", "#69BBFF", "#98ADC9"]
SIZE = 10
KEV = {True: "KEV match", False: "No local KEV match", None: "KEV evidence unavailable"}


def plain(value, *, width="stretch"):
    """Keep markup literal and strip directional overrides and control characters."""
    st.text("".join(c if not unicodedata.category(c).startswith("C") else " " for c in str(value)),
            width=width)


def stamp(value):
    if value is None or value.tzinfo is None:
        return "Unavailable"
    return value.astimezone(UTC).strftime("%d %b %Y · %H:%M UTC")


def age(value):
    if value is None or value.tzinfo is None:
        return "Age unavailable"
    seconds = (datetime.now(UTC) - value).total_seconds()
    if seconds < 0:
        return "Future timestamp"
    if seconds < 60:
        return "Under a minute ago"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    return f"{int(seconds // 86400)} d ago"


def priority(value):
    name = value or "Unassessed"
    st.badge(name, color=COLORS[name])


def page_controls(key, page):
    back, label, forward = st.columns([1, 2, 1], vertical_alignment="center")
    back.button("Previous", key=key + "_back", icon=":material/chevron_left:", width="stretch",
                disabled=not page.offset, on_click=st.session_state.update,
                args=({key: max(0, page.offset - page.limit)},))
    label.caption(f"Page {page.offset // page.limit + 1}  ·  {len(page.items)} records shown",
                  text_alignment="center")
    next_offset = page.offset + page.limit
    forward.button("Next", key=key + "_next", icon=":material/chevron_right:", width="stretch",
                   disabled=not page.has_more or next_offset > 10000, on_click=st.session_state.update,
                   args=({key: next_offset},))
    if page.has_more and next_offset > 10000:
        st.info("The API pagination limit has been reached.")


def articles(items):
    if not items:
        st.info("No intelligence records found for this selection.")
    for row in items:
        with st.container(border=True):
            body, action = st.columns([5, 1], vertical_alignment="center")
            with body.container(gap=None):
                with st.container(horizontal=True, vertical_alignment="center"):
                    priority(row.priority)
                    if row.kev:
                        st.badge("KEV", color="violet")
                    st.markdown(f":gray[#{row.id}  ·  Published {stamp(row.published_at)}]")
                    plain(" · ".join(row.source_names) or "Source unavailable", width="content")
                plain(row.title)
            with action:
                st.button("Report", icon=":material/arrow_forward:", key=f"open_{row.id}",
                          on_click=st.session_state.update, args=({"report": row.id},))


def distribution(stats):
    rows = [{"priority": p, "records": stats.unassessed if p == "Unassessed"
             else stats.by_priority.get(p, 0)} for p in COLORS]
    if not stats.intelligence:
        st.info("No priority data available yet.")
        return
    st.vega_lite_chart(spec={
        "data": {"values": rows}, "height": 186, "background": "transparent",
        "encoding": {"y": {"field": "priority", "type": "nominal", "sort": list(COLORS),
                           "axis": {"title": None, "domain": False, "ticks": False,
                                    "labelColor": "#E8F1FF", "labelFontSize": 14, "labelPadding": 12}},
                     "x": {"field": "records", "type": "quantitative", "axis": None,
                           "scale": {"domain": [0, max(i["records"] for i in rows) * 1.3 + 1]}}},
        "layer": [
            {"mark": {"type": "bar", "height": 14, "cornerRadiusEnd": 4},
             "encoding": {"color": {"field": "priority", "type": "nominal", "legend": None,
                                    "scale": {"domain": list(COLORS), "range": PALETTE}}}},
            {"mark": {"type": "text", "align": "left", "dx": 8, "fontSize": 14, "color": "#E8F1FF"},
             "encoding": {"text": {"field": "records", "type": "quantitative", "format": ","}}},
        ], "config": {"view": {"stroke": None}},
    }, theme=None, width="stretch", alt=", ".join(f"{r['priority']} {r['records']}" for r in rows))


def coverage(stats):
    total = stats.vulnerabilities
    if total == 0:
        st.info("NVD enrichment coverage unavailable · No CVEs recorded")
        return
    ratio = stats.enriched / total
    st.progress(ratio, text=f"NVD enrichment coverage · {stats.enriched:,} of {total:,} CVEs ({ratio:.1%})")


def interpretation():
    with st.expander("Triage priority, CVSS severity and organizational exposure"):
        st.write("Triage priority ranks reports for analyst review using ThreatCortex scores. "
                 "CVSS describes the technical severity of a vulnerability. "
                 "A KEV listing records known exploitation elsewhere.")
        st.write("Verifying organizational exposure requires matching affected products and versions "
                 "to your assets and checking their configuration and patch state. "
                 "This dashboard has no local asset evidence.")


def overview():
    stats = client.get("statistics")
    metrics = [("Intelligence", stats.intelligence, "article"), ("Sources", stats.sources, "rss_feed"),
               ("CVEs", stats.vulnerabilities, "bug_report"), ("CISA KEV", stats.kev_entries, "verified"),
               ("NVD enriched", stats.enriched, "database")]
    for col, (label, count, icon) in zip(st.columns(5), metrics):
        col.metric(label, f"{count:,}", border=True, icon=f":material/{icon}:")
    coverage(stats)
    chart, sync = st.columns([3, 2])
    with chart.container(border=True):
        st.subheader("Triage priority")
        distribution(stats)
    with sync.container(border=True):
        st.subheader("Data freshness")
        st.caption("Last successful CISA KEV synchronization")
        plain(stamp(stats.kev_last_sync))
        st.divider()
        st.caption("Latest observed feed retrieval")
        sources = client.get("sources", limit=50)
        latest = max(sources.items, key=lambda s: s.last_retrieved, default=None)
        if latest:
            plain(f"{latest.source_name} · {age(latest.last_retrieved)}")
            st.caption(stamp(latest.last_retrieved))
        else:
            st.info("No source observations available.")
        if sources.has_more:
            st.caption("Based on the first 50 sources.")
    st.subheader("Latest intelligence")
    st.caption("Newest publication first. Records without publication dates appear last.")
    articles(client.get("intelligence", limit=5).items)


def clear_filters():
    st.session_state.update(filters={}, intel_offset=0)
    st.session_state.search_generation = st.session_state.get("search_generation", 0) + 1


def filters():
    current = st.session_state.get("filters", {})
    categories = Filters.model_json_schema()["properties"]["category"]["anyOf"][0]["enum"]
    with st.form(f"search_{st.session_state.get('search_generation', 0)}"):
        a, b, c = st.columns([2, 1, 1])
        query = a.text_input("Search titles and descriptions", current.get("q", ""), max_chars=120)
        cve = b.text_input("CVE ID", current.get("cve", ""), max_chars=28, placeholder="CVE-YYYY-NNNN")
        sort = {"Published": "published_at", "Last seen": "last_seen", "Triage score": "triage_score"}
        order = c.selectbox("Sort descending", list(sort),
                            index=list(sort.values()).index(current.get("sort", "published_at")))
        values = {"q": query.strip(), "cve": cve.strip().upper(), "sort": sort[order]}
        a, b, c, d = st.columns([1, 1.5, 1, 1])
        for col, name, options in [(a, "source", list(SOURCES)), (b, "category", categories),
                                   (c, "priority", list(get_args(Priority))), (d, "kev", ["true", "false", "unknown"])]:
            choices = [None, *options]
            values[name] = col.selectbox(name.upper() if name == "kev" else name.title(), choices,
                                         index=choices.index(current.get(name)),
                                         format_func=lambda x: x or "All")
        a, b, c, d = st.columns([1.4, 1.4, 1, 1], vertical_alignment="bottom")
        for col, key, label in [(a, "published_from", "Published from"), (b, "published_to", "Through")]:
            initial = date.fromisoformat(current[key]) if current.get(key) else None
            day = col.date_input(label, initial, min_value=date(1970, 1, 1), format="YYYY-MM-DD")
            values[key] = day.isoformat() if day else None
        applied = c.form_submit_button("Apply filters", type="primary", width="stretch")
        d.form_submit_button("Clear", on_click=clear_filters, width="stretch")
    if applied:
        current = {k: v for k, v in values.items() if v}
        try:
            Filters.model_validate(current)
        except ValidationError:
            st.warning("Check the CVE format, search text and publication date range.")
            st.stop()
        st.session_state.update(filters=current, intel_offset=0)
    return current


def intelligence():
    current = filters()
    interpretation()
    st.caption("KEV false means no local match for linked CVEs. Unknown means insufficient evidence.")
    page = client.get("intelligence", limit=SIZE, offset=st.session_state.get("intel_offset", 0), **current)
    articles(page.items)
    page_controls("intel_offset", page)


def score(value):
    return "Unavailable" if value is None else f"{value:g}"


def vulnerability(row):
    with st.container(border=True, gap=None):
        with st.container(horizontal=True, vertical_alignment="center"):
            plain(row.cve_id, width="content")
            st.badge(KEV[row.kev], color="violet" if row.kev else "gray")
            plain(f"CVSS {row.cvss_version or 'version unavailable'}  ·  Base {score(row.base_score)}"
                  f"  ·  Severity {row.severity or 'unavailable'}", width="content")
        plain(f"NVD status: {row.nvd_status or 'unavailable'}  ·  Retrieved {stamp(row.nvd_retrieved_at)}"
              f"  ·  KEV added {row.kev_date_added or 'unavailable'}")
        st.markdown(f":gray[First seen {stamp(row.first_seen)}  /  Last seen {stamp(row.last_seen)}]")


def summary(report):
    draft = report.ai_summary
    if draft:
        evidence = {"article": {}, **{v.cve_id: {} for v in report.vulnerabilities}}
        if report.assessed_at:
            evidence["assessment"] = {}
        try:
            validate_output(draft.model_dump(include=set(Summary.model_fields)), evidence)
        except AnalysisError:
            draft = None
    if not draft:
        st.info("No validated AI summary available")
        return
    with st.container(horizontal=True):
        st.badge("AI-generated", color="violet")
        st.badge("Analyst review required", color="orange")
    st.caption(stamp(draft.analyzed_at))
    plain(draft.summary)
    st.markdown("**Key findings**")
    for finding in draft.key_findings:
        plain(f"• {finding.text}  [{', '.join(finding.evidence_ids)}]")
    for title, lines in [("Defensive implications", draft.defensive_implications),
                         ("Evidence limitations", draft.evidence_limitations)]:
        st.markdown(f"**{title}**")
        for line in lines:
            plain("• " + line)


def report(item_id):
    st.button("Back to list", icon=":material/arrow_back:", on_click=st.session_state.pop, args=("report",))
    row = client.get("report", id=item_id)
    with st.container(border=True):
        with st.container(horizontal=True):
            priority(row.priority)
            st.badge(KEV[row.kev], color="violet" if row.kev else "gray")
        plain(row.title)
        st.divider()
        plain(row.description or "Description unavailable")
        plain("Categories · " + (", ".join(row.categories) if row.categories else "Unavailable"))
        st.caption(f"Published {stamp(row.published_at)}  /  First seen {stamp(row.first_seen)}"
                   f"  /  Last seen {stamp(row.last_seen)}")
    for col, (label, value) in zip(st.columns(3), [
        ("Triage / 100", row.triage_score), ("Profile relevance / 100", row.relevance_score),
        ("Maximum CVSS / 10 at assessment", row.max_cvss),
    ]):
        col.metric(label, score(value), border=True)
    with st.expander("How triage priority is calculated"):
        st.caption("Assessed " + stamp(row.assessed_at))
        st.write("Low 0–24 · Medium 25–49 · High 50–74 · Urgent 75–100")
        st.write("Triage combines maximum CVSS (up to 25 points), KEV membership (25), "
                 "reporting cues (20), publication age (15) and profile relevance (15). "
                 "The API omits individual factor contributions. Current CVE data may have changed.")
    interpretation()
    st.subheader("Analysis draft")
    summary(row)
    st.subheader("Provenance")
    for source in row.provenance:
        plain(f"{source.source_name} ({source.source_id})")
        st.caption(f"Published {stamp(source.published_at)}  /  Retrieved {stamp(source.retrieved_at)}")
    if not row.provenance:
        st.info("Source observations unavailable.")
    if row.provenance_truncated:
        st.warning("The API returned only the first 16 observations.")
    st.subheader("Correlated vulnerabilities")
    for vuln in row.vulnerabilities:
        vulnerability(vuln)
    if not row.vulnerabilities:
        st.info("No linked CVEs recorded.")
    if row.vulnerabilities_truncated:
        st.warning("The API returned only the first 50 CVEs.")


SORTS = {
    "Recently observed": "last_seen",
    "NVD-enriched first": "nvd",
    "Highest available CVSS": "cvss",
    "Most recent KEV additions": "kev_added",
    "CVE ID": "cve_id",
}


def reset_inventory():
    st.session_state.update(inventory_sort="Recently observed", inventory_cve="",
                            vulnerabilities_offset=0, kev_offset=0)


def vulnerabilities():
    coverage(client.get("statistics"))
    interpretation()
    tab = st.segmented_control("Dataset", ["CVE inventory", "CISA KEV"], default="CVE inventory",
                               required=True, label_visibility="collapsed", on_change=reset_inventory)
    st.markdown(":gray[A local KEV non-match does not rule out exploitation. Missing evidence remains unknown.]")
    params = {}
    if tab == "CVE inventory":
        resource = "vulnerabilities"
        order, lookup = st.columns([1, 2], vertical_alignment="bottom")
        selected = order.selectbox("Sort CVEs", list(SORTS), key="inventory_sort",
                                   on_change=st.session_state.update, args=({"vulnerabilities_offset": 0},))
        params["sort"] = SORTS[selected]
        with lookup.form("lookup", border=False):
            field, search, clear = st.columns([2, 1, 1], vertical_alignment="bottom")
            cve = field.text_input("Exact CVE ID", key="inventory_cve", max_chars=28,
                                   placeholder="Leave blank to browse")
            if search.form_submit_button("Search", type="primary", width="stretch"):
                st.session_state.vulnerabilities_offset = 0
            clear.form_submit_button("Clear", on_click=reset_inventory, width="stretch")
        if cve.strip():
            value = cve.strip().upper()
            if not re.fullmatch(CVE_PATTERN, value):
                st.warning("Enter a complete CVE ID, such as CVE-2025-12345.")
                return
            params["cve"] = value
    else:
        st.markdown(":gray[Newest CISA additions first. Due dates are catalog guidance. "
                    "Local remediation status is unavailable.]")
        resource = "kev"
    key = resource + "_offset"
    page = client.get(resource, limit=SIZE, offset=st.session_state.get(key, 0), **params)
    if not page.items:
        st.info("No matching CVE in local records." if "cve" in params else "No records available on this page.")
    for row in page.items:
        if resource == "vulnerabilities":
            vulnerability(row)
        else:
            with st.container(border=True, gap=None):
                with st.container(horizontal=True, vertical_alignment="center"):
                    st.badge("CISA KEV", color="violet")
                    plain(f"{row.cve_id}  ·  {row.vendor} / {row.product}", width="content")
                plain(row.vulnerability_name)
                plain(f"Ransomware use: {row.ransomware_use}  ·  Added {row.date_added}  ·  Due {row.due_date}")
                plain(f"Catalog {row.catalog_version}  ·  Retrieved {stamp(row.retrieved_at)}")
    if "cve" not in params:
        page_controls(key, page)


def sources():
    st.caption("Configured feeds come from the local registry. Retrieval age reflects stored observations only.")
    page = client.get("sources", limit=50, offset=st.session_state.get("source_offset", 0))
    observed = {s.source_id: s for s in page.items}
    keys = list(observed) if page.offset else list(dict.fromkeys([*SOURCES, *observed]))
    for key in keys:
        row = observed.get(key)
        with st.container(border=True):
            info, count, updated = st.columns([2, 1, 2])
            with info:
                st.badge("Configured" if key in SOURCES else "Observed only", color="primary")
                plain(SOURCES[key].name if key in SOURCES else row.source_name)
                plain(key)
            count.metric("Attributed items", f"{row.item_count:,}" if row else "—")
            with updated:
                st.caption("Latest retrieval")
                if row:
                    plain(age(row.last_retrieved))
                    st.caption(stamp(row.last_retrieved))
                else:
                    plain("No observation on this page" if page.has_more else "No observation returned")
    if page.has_more or page.offset:
        page_controls("source_offset", page)
