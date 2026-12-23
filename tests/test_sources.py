import pytest

from threatcortex.ingestion import __main__ as cli
from threatcortex.ingestion.sources import SOURCES, lookup


def test_approved_sources():
    expected = {
        "cisa": ("CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/alerts.xml"),
        "sans": ("SANS Internet Storm Center", "https://isc.sans.edu/rssfeed.xml"),
        "securityweek": ("SecurityWeek", "https://www.securityweek.com/feed/"),
        "krebs": ("KrebsOnSecurity", "https://krebsonsecurity.com/feed/"),
    }
    assert SOURCES.keys() == expected.keys()
    for source_id, (name, url) in expected.items():
        source = lookup(source_id)
        assert (source.id, source.name, source.url) == (source_id, name, url)


def test_cli_help_lists_active_sources(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ingestion", "--help"])
    with pytest.raises(SystemExit) as result:
        cli.main()
    assert result.value.code == 0
    help_text = capsys.readouterr().out
    assert all(source_id in help_text for source_id in SOURCES)
    assert "bleepingcomputer" not in help_text
