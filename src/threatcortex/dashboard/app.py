"""Run from the repository root with streamlit run."""
import streamlit as st

from threatcortex.dashboard import client, views

PAGES = {
    "Overview": ("space_dashboard", views.overview),
    "Threat Intelligence": ("radar", views.intelligence),
    "Vulnerability Intelligence": ("bug_report", views.vulnerabilities),
    "Intelligence Sources": ("rss_feed", views.sources),
}


def navigate(page):
    if page == "Vulnerability Intelligence":
        views.reset_inventory()
    st.session_state.page = page
    st.session_state.pop("report", None)


def main():
    st.set_page_config(page_title="ThreatCortex AI", page_icon=":material/shield:", layout="wide")
    page = st.session_state.get("page", "Overview")
    item_id = st.session_state.get("report")
    with st.sidebar:
        st.header(":primary[:material/shield:] ThreatCortex AI")
        st.caption("INTELLIGENCE  /  ANALYST CONSOLE")
        st.divider()
        for name, (icon, _) in PAGES.items():
            st.button(name, icon=f":material/{icon}:", width="stretch", on_click=navigate,
                      args=(name,), type="primary" if name == page else "secondary")
        st.divider()
        st.badge("Read-only API · v1", icon=":material/lock:", color="primary")
        st.caption("Times are shown in UTC. Refresh manually to retrieve current data.")
    heading, refresh = st.columns([4, 1], vertical_alignment="center")
    heading.title(f"Intelligence report #{item_id}" if item_id else page)
    refresh.button("Refresh", icon=":material/refresh:", width="stretch")
    try:
        with st.spinner("Loading intelligence…"):
            if item_id:
                views.report(item_id)
            else:
                PAGES[page][1]()
    except client.Configuration:
        st.error("Dashboard credentials unavailable. Check the server configuration and file permissions.")
    except client.Authentication:
        st.error("API authentication failed. Check the server credential and refresh.")
    except client.Unavailable:
        st.error("Intelligence unavailable. Check the local API and refresh.")
    except Exception:
        st.error("Unable to display this response. Refresh to try again.")


if __name__ == "__main__":
    main()
