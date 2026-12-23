# Synthetic dashboard demonstration

The [showcase](../../README.md#dashboard-showcase) uses genuine Chromium captures of the ThreatCortex AI Streamlit dashboard. The [fixture harness](../../demo/dashboard.py) supplies in-memory Pydantic objects and a fictional source registry in a dedicated process. It calls the original dashboard entry point and views. This demonstrates the interface only. No API server, credential, database, external feed or model is required.

| Capture | Content |
| --- | --- |
| [Overview](overview.png) | Ten fictional reports, seven simulated vulnerabilities, four sources and triage counts |
| [Threat intelligence](threat-intelligence.png) | Search controls and recent exercise reports |
| [Vulnerability intelligence](vulnerability-intelligence.png) | Zero-year identifiers, fabricated exercise scores and simulated catalog matches |
| [Analysis fixture](ai-analysis.png) | Report 101 with a hand-written draft shown through the normal analyst review panel |
| [Intelligence sources](intelligence-sources.png) | Fictional source names, counts and relative retrieval times |

The harness provides sample drafts for reports 101 and 102. The standard AI-generated badge is part of the review panel. Both drafts are fixtures. The synthetic banner and summary identify them explicitly. Timestamps are relative to session startup. CVE-0000 identifiers are exercise labels. Catalog membership, severity and rankings are illustrative.

## Run the demo

Use a clean evaluation copy with Python 3.12. From its root run

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
PYTHONPATH="$PWD/src" .venv/bin/python -m streamlit run demo/dashboard.py --server.address=127.0.0.1 --server.port=18743 --server.headless=true
```

Open [the loopback demo](http://127.0.0.1:18743). Verify the synthetic banner before capturing. Run the harness in its own process because it substitutes the view's data provider. Never import it into a live dashboard process. Stop with Ctrl+C.

## Recapture

Use a browser viewport 1600 CSS pixels wide at normal zoom. Keep the banner visible and capture the viewport without browser chrome. Wait for the fonts and chart to settle. Capture Overview at height 984, Threat Intelligence at 1040 with the default filters, then open the first Report at 1206. Capture Vulnerability Intelligence at 1070 with Recently observed selected and Intelligence Sources at 980. Use the filenames above. Check all pixels and metadata before replacing files. Recheck the README, candidate inventory and privacy review after any change.
